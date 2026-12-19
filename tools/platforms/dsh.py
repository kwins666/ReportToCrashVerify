"""DeepSeek Harness (DSH) user-skill installation adapter.

The adapter contract below was verified against the installed DeepSeek Harness
Desktop ``@deepseek-ai/dsh`` **0.3.0-rc.4** (Runtime.getVersion and the packaged
manifest), not guessed:

* installed docs ``docs/subsystems/skills.md`` and
  ``@deepseek-ai/dsh-skill-filesystem/README.md``: the ``user-dsh`` root is
  ``<dshHome>/skills`` (rank 400), where ``dshHome`` is an explicit configured
  path, otherwise non-blank ``$DSH_HOME``, otherwise ``~/.dsh``;
* the local provider scans directory bundles ``<root>/<name>/SKILL.md`` and
  flat files directly under the root (no recursive discovery), and the docs
  state that symlinked directories and flat files open as regular files and
  that a symlink is followed to the real instruction file (``realpath`` in the
  installed ``src/index.ts``);
* the profile at ``$DSH_PROFILE_DIR`` did not override ``dshHome``,
  ``customSkillDirs`` or ``includeDefaultRoots``; any such override is an
  unverified discovery layout and fails closed here.

This module only describes and checks the platform.  It never writes to the
DSH installation or profile.  File availability is not proof that a running
DSH session has loaded the skill.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Mapping

try:  # POSIX account database; used only to recognize the real ~/.dsh.
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None  # type: ignore[assignment]


SKILL_NAME = 'report-to-crash-verify'
DSH_PACKAGE_NAME = '@deepseek-ai/dsh'

#: Exact installed version against which discovery/symlink behaviour was read.
VERIFIED_DSH_VERSION = '0.3.0-rc.4'
SUPPORTED_DSH_VERSIONS = frozenset({VERIFIED_DSH_VERSION})

#: Profile keys that would move or disable the default local skill roots.
_DISCOVERY_TOKENS = (
    '@deepseek-ai/dsh-skill-filesystem',
    'dsh-skill-filesystem',
    'dshHome',
    'customSkillDirs',
    'includeDefaultRoots',
    'bundledSkillDir',
)

DISCOVERY_SUMMARY = (
    'user-dsh root <dshHome>/skills; directory bundle <name>/SKILL.md; '
    'symlinked skill directories are followed by the local provider'
)


class PlatformError(Exception):
    """A platform is unsupported or its discovery layout cannot be verified."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _absolute(raw: os.PathLike[str] | str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(os.fspath(raw))))


def _account_home() -> Path | None:
    if pwd is None:
        return None
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (KeyError, OSError):
        return None


@dataclass(frozen=True)
class DshPlatform:
    name: str
    home: Path
    platform_root: Path
    skill_target: Path
    dsh_home: Path
    platform_dir_explicit: bool


def resolve(
    home: os.PathLike[str] | str,
    platform_dir: os.PathLike[str] | str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    home_explicit: bool = False,
) -> DshPlatform:
    """Resolve DSH's official user skill registration path.

    ``platform_dir`` is the platform's skill registration root (normally
    ``<dshHome>/skills``); the skill is installed at ``platform_dir/SKILL.md``'s
    enclosing directory ``<platform_dir>/report-to-crash-verify``.  For an
    explicitly supplied ``--home`` the ambient ``DSH_HOME`` is ignored so a
    sandbox cannot be redirected into the real profile; an explicit
    ``--platform-dir`` always wins.
    """
    env = os.environ if env is None else env
    home_path = _absolute(home)
    dsh_env = (env.get('DSH_HOME') or '').strip()
    external_dsh_home: Path | None = None
    if dsh_env and not home_explicit:
        candidate = _absolute(dsh_env)
        try:
            candidate.resolve(strict=False).relative_to(home_path.resolve(strict=False))
        except (OSError, ValueError):
            # A custom DSH_HOME outside the selected HOME is a legitimate
            # override, but the account's real ~/.dsh inherited from an
            # ambient environment must not redirect a temp/sandboxed HOME.
            real_home = _account_home()
            real_default: Path | None = None
            if real_home is not None:
                real_default = real_home / '.dsh'
            if real_default is not None and candidate.resolve(strict=False) == real_default.resolve(strict=False):
                external_dsh_home = candidate
            else:
                dsh_env = str(candidate)
        else:
            dsh_env = str(candidate)
    if platform_dir is not None:
        raw_root = os.fspath(platform_dir)
        if not raw_root.strip():
            raise PlatformError('BAD_PLATFORM_DIR', '--platform-dir must not be empty')
        platform_root = _absolute(raw_root)
        explicit = True
        if external_dsh_home is not None:
            dsh_home = external_dsh_home
        elif dsh_env and not home_explicit:
            dsh_home = _absolute(dsh_env)
        else:
            dsh_home = home_path / '.dsh'
    elif external_dsh_home is not None:
        raise PlatformError(
            'PLATFORM_MISMATCH',
            f'DSH_HOME={dsh_env} is the real account DSH root, which lies outside the selected HOME '
            f'{home_path}. Refusing to use an ambient real-host root from a sandboxed or redirected '
            'HOME; pass --platform-dir '
            'explicitly (for example --platform-dir "$DSH_HOME/skills") or select the matching --home.',
        )
    elif dsh_env and not home_explicit:
        dsh_home = _absolute(dsh_env)
        platform_root = dsh_home / 'skills'
        explicit = False
    else:
        dsh_home = home_path / '.dsh'
        platform_root = dsh_home / 'skills'
        explicit = False
    return DshPlatform(
        name='dsh',
        home=home_path,
        platform_root=platform_root,
        skill_target=platform_root / SKILL_NAME,
        dsh_home=dsh_home,
        platform_dir_explicit=explicit,
    )


def _reject_discovery_override(path: Path, label: str) -> None:
    try:
        text = path.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as error:
        raise PlatformError(
            'PLATFORM_MISMATCH',
            f'cannot read DSH profile config {path}: {error}. '
            'The skill discovery layout cannot be verified; refusing to install.',
        ) from error
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith('#'):
            continue
        if any(token in line for token in _DISCOVERY_TOKENS):
            raise PlatformError(
                'PLATFORM_MISMATCH',
                f'DSH profile {label} customizes local skill discovery at '
                f'{path.name}:{number}. The default <dshHome>/skills layout was '
                'not verified for this profile; reconcile the profile or install '
                'the skill manually. Refusing to install.',
            )


def inspect_host(platform: DshPlatform, env: Mapping[str, str] | None = None) -> dict:
    """Check the readable DSH installation/profile before touching the target.

    Returns evidence recorded in the install manifest.  Raises
    :class:`PlatformError` (fail closed) for a readable installation of another
    package or an unverified version, or for a profile that changes the local
    skill discovery layout.  Packaged ASAR paths are not readable by the
    bootstrap Python; for those the pinned, verified baseline is reported as
    the version source and the doctor still says host loading is unverified.
    """
    env = os.environ if env is None else env
    facts: dict = {
        'platform': 'dsh',
        'verified_dsh_version': VERIFIED_DSH_VERSION,
        'discovery': DISCOVERY_SUMMARY,
        'symlinked_skill_directories': True,
        'skill_root': str(platform.platform_root),
        'skill_target': str(platform.skill_target),
        'platform_root_explicit': platform.platform_dir_explicit,
    }

    install_raw = (env.get('DSH_INSTALL_DIR') or '').strip()
    facts['dsh_install_dir'] = install_raw or None
    if install_raw:
        install_path = Path(install_raw)
        if any(part.endswith('.asar') for part in install_path.parts):
            # Desktop packages live inside app.asar, which ordinary Python file
            # APIs cannot traverse.  The adapter baseline is the version that
            # was verified from the running runtime and packaged manifest.
            facts['dsh_version'] = VERIFIED_DSH_VERSION
            facts['version_source'] = (
                'pinned verification baseline (packaged ASAR DSH_INSTALL_DIR is '
                'not inspected by bootstrap Python)')
            facts['dsh_version_readable'] = False
        elif not install_path.is_dir():
            raise PlatformError(
                'PLATFORM_MISMATCH',
                f'DSH_INSTALL_DIR={install_raw} does not exist or is not a readable directory; '
                'the installed DSH package cannot be verified. Refusing to install.',
            )
        else:
            manifest_path = install_path / 'package.json'
            if not manifest_path.is_file():
                raise PlatformError(
                    'PLATFORM_MISMATCH',
                    f'DSH_INSTALL_DIR={install_raw} has no readable package.json; '
                    'the installed DSH package cannot be verified. Refusing to install.',
                )
            try:
                package = json.loads(manifest_path.read_text(encoding='utf-8'))
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                raise PlatformError(
                    'PLATFORM_MISMATCH',
                    f'cannot read DSH package manifest {manifest_path}: {error}. '
                    'Refusing to install.',
                ) from error
            if not isinstance(package, dict):
                raise PlatformError(
                    'PLATFORM_MISMATCH',
                    f'DSH package manifest {manifest_path} is not a JSON object; '
                    'refusing to install.',
                )
            name = package.get('name')
            version = package.get('version')
            if name != DSH_PACKAGE_NAME:
                raise PlatformError(
                    'PLATFORM_MISMATCH',
                    f'DSH_INSTALL_DIR={install_raw} describes {name!r}, not '
                    f'{DSH_PACKAGE_NAME}; refusing to install.',
                )
            if version not in SUPPORTED_DSH_VERSIONS:
                raise PlatformError(
                    'UNSUPPORTED_DSH_VERSION',
                    f'DSH {version} at {install_raw} is not a verified target. '
                    f'This adapter was verified only against {VERIFIED_DSH_VERSION}; '
                    're-verify skill discovery and update tools/platforms/dsh.py '
                    'before installing.',
                )
            facts['dsh_version'] = version
            facts['version_source'] = f'package.json at {manifest_path}'
            facts['dsh_version_readable'] = True
    else:
        facts['dsh_version'] = VERIFIED_DSH_VERSION
        facts['version_source'] = (
            'pinned verification baseline (verified against installed DSH '
            f'{VERIFIED_DSH_VERSION}; no readable DSH_INSTALL_DIR supplied)')
        facts['dsh_version_readable'] = False

    profile_raw = (env.get('DSH_PROFILE_DIR') or '').strip()
    facts['profile_dir'] = profile_raw or None
    facts['profile_overrides_checked'] = False
    if profile_raw:
        profile = Path(profile_raw)
        if not profile.is_dir():
            raise PlatformError(
                'PLATFORM_MISMATCH',
                f'DSH_PROFILE_DIR={profile_raw} is not a readable directory; '
                'the DSH profile skill discovery layout cannot be verified. Refusing to install.',
            )
        facts['profile_overrides_checked'] = True
        for name in ('cordis.patch.yml', 'cordis.yml'):
            candidate = profile / name
            if candidate.is_file():
                _reject_discovery_override(candidate, str(profile))
    return facts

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
import plistlib
from typing import Mapping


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
    enclosing directory ``<platform_dir>/report-to-crash-verify``.

    An ambient ``DSH_HOME`` is honored only when it resolves inside the
    selected HOME (a sandbox or an explicitly matching ``--home``).  An
    external ambient value is never followed implicitly: an explicit
    ``--platform-dir`` always determines the registration root itself, and a
    deliberately external ``DSH_HOME`` requires the explicit opt-in
    ``RTC_ALLOW_EXTERNAL_DSH_HOME=1``.  Otherwise an implicit HOME refuses
    with ``PLATFORM_MISMATCH`` and an explicit non-matching ``--home`` ignores
    the ambient value in favor of its own ``<home>/.dsh``.
    """
    env = os.environ if env is None else env
    home_path = _absolute(home)
    home_resolved = home_path.resolve(strict=False)
    dsh_env = (env.get('DSH_HOME') or '').strip()
    candidate = _absolute(dsh_env) if dsh_env else None
    allow_external = (env.get('RTC_ALLOW_EXTERNAL_DSH_HOME') or '').strip() == '1'

    def inside_selected_home(path: Path) -> bool:
        try:
            path.resolve(strict=False).relative_to(home_resolved)
        except (OSError, ValueError):
            return False
        return True

    use_ambient = candidate is not None and (inside_selected_home(candidate) or allow_external)
    if platform_dir is not None:
        raw_root = os.fspath(platform_dir)
        if not raw_root.strip():
            raise PlatformError('BAD_PLATFORM_DIR', '--platform-dir must not be empty')
        platform_root = _absolute(raw_root)
        explicit = True
        # An explicit registration root always wins.  DSH_HOME is recorded
        # only when it is genuinely selected or explicitly opted into.
        dsh_home = candidate if use_ambient and candidate is not None else home_path / '.dsh'
    elif candidate is not None and use_ambient:
        dsh_home = candidate
        platform_root = dsh_home / 'skills'
        explicit = False
    elif candidate is not None and not home_explicit:
        raise PlatformError(
            'PLATFORM_MISMATCH',
            f'ambient DSH_HOME={dsh_env} lies outside the selected HOME {home_path}. '
            'Refusing to let an inherited DSH_HOME redirect a sandboxed or redirected HOME. '
            'Pass --platform-dir explicitly (for example --platform-dir "$DSH_HOME/skills"), '
            'select a matching --home that contains DSH_HOME, or deliberately opt in with '
            'RTC_ALLOW_EXTERNAL_DSH_HOME=1.',
        )
    else:
        # No ambient value, or an explicit non-matching --home owns its own
        # <home>/.dsh profile.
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
    :class:`PlatformError` with code ``PLATFORM_UNVERIFIED`` (fail closed) when
    no readable host evidence proves the installed DSH version: an unset or
    missing ``DSH_INSTALL_DIR``, an unreadable/mismatched package manifest for
    a normal install, or a missing/unreadable bundle archive or
    ``Contents/Info.plist`` without a matching ``CFBundleShortVersionString``
    for a packaged macOS application.  The pinned constant alone is never
    accepted as evidence.  A profile that changes the local skill discovery
    layout raises ``PLATFORM_MISMATCH``.  The doctor still says host loading is
    unverified because no running DSH session is queried.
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
    if not install_raw:
        raise PlatformError(
            'PLATFORM_UNVERIFIED',
            'DSH_INSTALL_DIR is not set; the installed DSH package or application bundle '
            'cannot be verified. Set DSH_INSTALL_DIR to the installed DSH package directory '
            'or to the packaged app bundle path. Refusing to install.',
        )
    install_path = _absolute(install_raw)
    parts = install_path.parts
    asar_index = next((index for index, part in enumerate(parts) if part.endswith('.asar')), None)
    app_index = next((index for index, part in enumerate(parts) if part.endswith('.app')), None)
    if asar_index is not None or app_index is not None:
        # A packaged macOS app stores its JS code inside app.asar, which is a
        # regular file, not a traversable directory.  Verify the real bundle
        # archive and its Info.plist as host evidence instead of trusting a
        # constant or assuming an arbitrary ".asar" path exists.
        if app_index is None:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH_INSTALL_DIR={install_raw} names a .asar path that is not inside a macOS .app '
                'bundle; the installed DSH application metadata cannot be verified. Refusing to install.',
            )
        bundle = Path(*parts[:app_index + 1])
        archive = (Path(*parts[:asar_index + 1]) if asar_index is not None
                   else bundle / 'Contents' / 'Resources' / 'app.asar')
        if not archive.is_file():
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle archive {archive} is missing or not a regular file; '
                'the installed DSH application cannot be verified. Refusing to install.',
            )
        try:
            with open(archive, 'rb') as handle:
                first_byte = handle.read(1)
        except OSError as error:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'cannot read packaged DSH bundle archive {archive}: {type(error).__name__}; '
                'the installed DSH application cannot be verified. Refusing to install.',
            ) from error
        if not first_byte:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle archive {archive} is empty; the installed DSH application '
                'cannot be verified. Refusing to install.',
            )
        metadata_path = bundle / 'Contents' / 'Info.plist'
        if not metadata_path.is_file():
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle metadata {metadata_path} is missing or not a regular file; '
                'the installed DSH version cannot be verified. Refusing to install.',
            )
        try:
            with open(metadata_path, 'rb') as handle:
                metadata = plistlib.load(handle)
        except Exception as error:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'cannot read packaged DSH bundle metadata {metadata_path}: {type(error).__name__}; '
                'the installed DSH version cannot be verified. Refusing to install.',
            ) from error
        if not isinstance(metadata, dict):
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle metadata {metadata_path} is not a property-list dictionary; '
                'the installed DSH version cannot be verified. Refusing to install.',
            )
        version = metadata.get('CFBundleShortVersionString')
        if not isinstance(version, str) or not version.strip():
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle metadata {metadata_path} has no readable '
                'CFBundleShortVersionString; the installed DSH version cannot be verified. '
                'Refusing to install.',
            )
        if version not in SUPPORTED_DSH_VERSIONS:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'packaged DSH bundle reports CFBundleShortVersionString {version} at {bundle}; '
                f'this adapter was verified only against {VERIFIED_DSH_VERSION}. '
                'The installed DSH version cannot be verified as a supported target; re-verify skill discovery '
                'and update tools/platforms/dsh.py before installing.',
            )
        facts['dsh_version'] = version
        facts['version_source'] = (
            f'CFBundleShortVersionString {version} from {metadata_path}')
        facts['dsh_version_readable'] = True
        facts['dsh_bundle_path'] = str(bundle)
        facts['dsh_bundle_archive'] = str(archive)
        facts['dsh_metadata_path'] = str(metadata_path)
    else:
        if not install_path.is_dir():
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH_INSTALL_DIR={install_raw} does not exist or is not a readable directory; '
                'the installed DSH package cannot be verified. Refusing to install.',
            )
        manifest_path = install_path / 'package.json'
        if not manifest_path.is_file():
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH_INSTALL_DIR={install_raw} has no readable package.json; '
                'the installed DSH package cannot be verified. Refusing to install.',
            )
        try:
            package = json.loads(manifest_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'cannot read DSH package manifest {manifest_path}: {error}. '
                'The installed DSH package cannot be verified. Refusing to install.',
            ) from error
        if not isinstance(package, dict):
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH package manifest {manifest_path} is not a JSON object; '
                'the installed DSH package cannot be verified. Refusing to install.',
            )
        name = package.get('name')
        version = package.get('version')
        if name != DSH_PACKAGE_NAME:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH_INSTALL_DIR={install_raw} describes {name!r}, not '
                f'{DSH_PACKAGE_NAME}; the installed DSH package identity cannot be verified. '
                'Refusing to install.',
            )
        if version not in SUPPORTED_DSH_VERSIONS:
            raise PlatformError(
                'PLATFORM_UNVERIFIED',
                f'DSH {version} at {install_raw} is not a verified target. '
                f'This adapter was verified only against {VERIFIED_DSH_VERSION}; the installed version '
                'cannot be verified as supported; '
                're-verify skill discovery and update tools/platforms/dsh.py '
                'before installing.',
            )
        facts['dsh_version'] = version
        facts['version_source'] = f'package.json at {manifest_path}'
        facts['dsh_version_readable'] = True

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

"""Read-only portable installation preflight and opt-in GitHub stable release check."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

if __package__:
    from . import check_portable_archive as checker
else:
    import check_portable_archive as checker

REPO = 'kwins666/ReportToCrashVerify'
STABLE = r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'


def version(text):
    match = re.fullmatch(STABLE + r'(?:-rc\.([1-9]\d*))?', text, re.ASCII)
    if not match:
        raise ValueError('unsupported version')
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), rc is None, int(rc or 0)


def gh(*args):
    return subprocess.run(['gh', *args], check=True, timeout=120, capture_output=True,
                          env={**os.environ, 'GH_HOST': 'github.com', 'GH_PROMPT_DISABLED': '1'},
                          text=True).stdout


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


# Keep this reviewed schema-1 baseline when the candidate runtime advances.
# It is only for checking existing directories, not accepting new downloads.
INSTALLED_BASELINES = (('3.14.11', '20261215', 'runtime/python/bin/python3.14', '2.28'),)


def installed(root):
    """Check for local changes, not publisher identity. Never follow directory links."""
    marker = root / 'portable.json'
    if (root.is_symlink() or not root.is_dir() or marker.is_symlink() or not marker.is_file()
            or marker.stat().st_size > 16 * 1024 * 1024):
        raise ValueError('not a portable installation; check legacy ownership')
    data = checker._parse_marker(marker.read_bytes(), prior_runtimes=INSTALLED_BASELINES)
    members = data['_checked_members']
    required = {'VERSION', 'SKILL.md', 'bin/rtc', data['python']['executable']}
    if not required <= members.keys() or members['VERSION']['type'] != 'file' or 'install.json' in members:
        raise ValueError('incomplete or managed installation')
    dirs = {p.as_posix() for key in members for p in Path(key).parents}
    pending = [root]
    seen = set()
    while pending:
        for path in pending.pop().iterdir():
            if path == marker:
                continue
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode) and rel in dirs:
                pending.append(path)
                continue
            item = members.get(rel)
            if not item:
                raise ValueError(f'unknown installation entry: {rel}')
            if item['type'] == 'symlink':
                valid = stat.S_ISLNK(info.st_mode) and os.readlink(path) == item['target']
                if valid:
                    path.resolve(strict=True).relative_to(root.resolve())
            else:
                valid = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == item['size']
                         and stat.S_IMODE(info.st_mode) in (item['mode'], item['mode'] & ~0o222)
                         and digest(path) == item['sha256'])
            if not valid:
                raise ValueError(f'changed installation entry: {rel}')
            seen.add(rel)
    if seen != members.keys() or (root / 'VERSION').read_text().strip() != data['version']:
        raise ValueError('missing members or inconsistent VERSION')
    return data['version'], data['target']


def asset(release, name):
    matches = [a for a in release['assets'] if a['name'] == name]
    if len(matches) != 1:
        raise ValueError(f'expected exactly one {name}')
    item = matches[0]
    if (type(item['size']) is not int or not 0 < item['size'] <= (65536 if name == 'SHA256SUMS' else 2**30)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', item['digest'])):
        raise ValueError('invalid release asset size or digest')
    return item


def verify(release, archive, commit, target, latest, package):
    if release.get('immutable') is not True or archive.name != package['name']:
        raise ValueError('immutable release and exact target filename required')
    kit_name = f'rtc-{latest}-source-kit.tar.gz'
    kit = asset(release, kit_name)
    sidecar = asset(release, kit_name + '.sha256')
    expected_sidecar_size = len(f"{kit['digest'][7:]}  {kit_name}\n")
    if sidecar['size'] != expected_sidecar_size:
        raise ValueError('source-kit sidecar size mismatch')
    tag = release['tag_name']
    sums = archive.with_name('SHA256SUMS')
    gh('release', 'verify', tag, '-R', REPO)
    for path, meta in ((sums, asset(release, sums.name)), (archive, package)):
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != meta['size']
                or 'sha256:' + digest(path) != meta['digest']):
            raise ValueError(f'asset mismatch: {path.name}')
        gh('release', 'verify-asset', tag, str(path.absolute()), '-R', REPO)
        gh('attestation', 'verify', str(path.absolute()), '--repo', REPO,
           '--signer-workflow', REPO + '/.github/workflows/release-build.yml',
           '--source-digest', commit, '--predicate-type', 'https://slsa.dev/provenance/v1',
           '--deny-self-hosted-runners')
    expected = package['digest'][7:]
    lines = sums.read_text(encoding='ascii').splitlines()
    if [line for line in lines if line.endswith(archive.name)] != [expected + '  ' + archive.name]:
        raise ValueError('SHA256SUMS mismatch')
    report = checker.check_archive(archive, expected_target=target, expected_version=latest,
                                   expected_sha256=expected)
    if not report['success'] or not report['source_clean'] or report['source_commit'] != commit:
        raise ValueError('archive structure or source mismatch')


def inspect_update(root, *, check=False, archive=None, commit=None, legacy_manifest=None):
    if legacy_manifest is not None:
        if legacy_manifest.is_symlink() or not legacy_manifest.is_file():
            raise ValueError('invalid legacy manifest')
        owner = Path(json.loads(legacy_manifest.read_text())['skill_path'])
        if not owner.is_absolute() or owner.resolve() == root.resolve():
            raise ValueError('legacy ownership conflict; use the matching installer')
    if archive is not None or commit is not None:
        if not check or archive is None or not re.fullmatch('[0-9a-f]{40}', commit or ''):
            raise ValueError('verification requires --check, --archive and --commit (40 hex digits)')
    current, target = installed(root)
    current_key = version(current)
    result = dict(current=current, target=target, status='offline')
    if not check:
        return result
    release = json.loads(gh('api', '--hostname', 'github.com', f'repos/{REPO}/releases/latest'))
    tag = release['tag_name']
    if (release['draft'] is not False or release['prerelease'] is not False
            or not re.fullmatch('v' + STABLE, tag, re.ASCII) or version(tag[1:]) <= current_key):
        if archive is not None:
            raise ValueError('no newer stable release to verify')
        return result | dict(status='no_update')
    latest = tag[1:]
    package = asset(release, f'rtc-{latest}-{target}.tar.gz')
    result.update(status='available', latest=latest, asset=package['name'], size=package['size'],
                  source=f'https://github.com/{REPO}/releases/tag/{tag}')
    if archive is not None:
        verify(release, archive, commit, target, latest, package)
        result['status'] = 'verified'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='existing portable package directory')
    parser.add_argument('--check', action='store_true', help='allow GitHub metadata lookup')
    parser.add_argument('--legacy-manifest', type=Path, help='explicit legacy install.json to check for conflicts')
    parser.add_argument('--archive', type=Path, help='verify a separately downloaded archive and adjacent SHA256SUMS')
    parser.add_argument('--commit', help='independently confirmed source commit for the stable release')
    try:
        result = inspect_update(**vars(parser.parse_args()))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, checker.ArchiveError, subprocess.SubprocessError) as exc:
        print(json.dumps({'success': False, 'error': str(exc)}))
        return 1
    print(json.dumps({'success': True, **result}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

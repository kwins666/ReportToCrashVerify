"""Isolated installer, uninstaller, doctor and DSH adapter tests.

Every mutation happens below a fresh temporary HOME.  Backend tools are fake
programs in a controlled PATH (or small executable shims) so no test reaches
the network, changes the real profile, or installs into a system Python.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None


REPO = Path(__file__).resolve().parents[1]
REAL_PYTHON = Path(os.path.abspath(sys.executable))
INSTALL = REPO / 'install.sh'
UNINSTALL = REPO / 'uninstall.sh'
SKILL_NAME = 'report-to-crash-verify'
STATE_NAME = '.report-to-crash-verify'


def _executable(path: Path, text: str) -> None:
    path.write_text(text, encoding='utf-8')
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _script(lines: list[str]) -> str:
    return '\n'.join(lines) + '\n'


RUNTIME_SHIM = _script([
    '#!/bin/sh',
    'if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "install" ]; then',
    '  if [ -n "${FAKE_TOOL_LOG:-}" ]; then printf "%s\\n" "pip $*" >> "$FAKE_TOOL_LOG"; fi',
    '  if [ "${FAKE_PIP_FAIL:-}" = "1" ]; then',
    '    printf "%s\\n" "FAKE_PIP_ORIGINAL_ERROR: pip install refused" >&2',
    '    exit 43',
    '  fi',
    '  exit 0',
    'fi',
    'exec "$FAKE_REAL_PYTHON" "$@"',
])

UV = _script([
    '#!/bin/sh',
    r'if [ -n "${FAKE_TOOL_LOG:-}" ]; then printf "%s\n" "uv $*" >> "$FAKE_TOOL_LOG"; fi',
    'case "$1" in',
    '  venv)',
    '    if [ "${FAKE_UV_FAIL_ON:-}" = "venv" ] || [ "${FAKE_UV_FAIL_ON:-}" = "all" ]; then',
    r'      printf "%s\n" "FAKE_UV_ORIGINAL_ERROR: uv venv refused" >&2',
    '      exit 42',
    '    fi',
    '    shift',
    '    target=""',
    '    while [ "$#" -gt 0 ]; do target=$1; shift; done',
    '    /bin/mkdir -p "$target/bin" || exit 70',
    '    /bin/cp "$FAKE_RUNTIME_SHIM" "$target/bin/python" || exit 71',
    '    /bin/chmod 755 "$target/bin/python" || exit 72',
    r'    printf "%s\n" "uv = fake-uv" > "$target/pyvenv.cfg" || exit 73',
    '    exit 0',
    '    ;;',
    '  pip)',
    '    if [ "${FAKE_UV_FAIL_ON:-}" = "pip" ] || [ "${FAKE_UV_FAIL_ON:-}" = "all" ]; then',
    r'      printf "%s\n" "FAKE_UV_ORIGINAL_ERROR: uv pip refused" >&2',
    '      exit 42',
    '    fi',
    '    exit 0',
    '    ;;',
    r'  *) printf "FAKE_UV_UNEXPECTED: %s\n" "$*" >&2; exit 97 ;;',
    'esac',
])

BOOTSTRAP = _script([
    '#!/bin/sh',
    'if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then',
    r'  if [ -n "${FAKE_TOOL_LOG:-}" ]; then printf "%s\n" "bootstrap -m venv backend" >> "$FAKE_TOOL_LOG"; fi',
    '  if [ "${FAKE_VENV_FAIL:-}" = "1" ]; then',
    r'    printf "%s\n" "FAKE_VENV_ORIGINAL_ERROR: venv creation refused" >&2',
    '    exit 44',
    '  fi',
    '  shift 2',
    '  target=""',
    '  while [ "$#" -gt 0 ]; do target=$1; shift; done',
    '  /bin/mkdir -p "$target/bin" || exit 70',
    '  /bin/cp "$FAKE_RUNTIME_SHIM" "$target/bin/python" || exit 71',
    '  /bin/chmod 755 "$target/bin/python" || exit 72',
    r'  printf "%s\n" "command = fake-bootstrap -m venv" > "$target/pyvenv.cfg" || exit 73',
    '  exit 0',
    'fi',
    'exec "$FAKE_REAL_PYTHON" "$@"',
])


def _copy_repo(destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns('__pycache__', '*.pyc', '*.pyo')
    for name in ('install.sh', 'uninstall.sh', 'requirements.txt'):
        shutil.copy2(REPO / name, destination / name)
    shutil.copytree(REPO / 'skills', destination / 'skills', ignore=ignore)
    # Synthetic legacy source fixture, not a release or the live checkout.
    from version_fixture import set_fixture_version
    set_fixture_version(destination / 'skills/report-to-crash-verify', '0.4.0')
    shutil.copytree(REPO / 'tools', destination / 'tools', ignore=ignore)
    return destination


def _snapshot(root: Path) -> dict[str, tuple]:
    """Read-only fingerprint of every entry below ``root`` (including mtimes)."""
    result: dict[str, tuple] = {}
    if not root.exists():
        return result
    root_stat = root.lstat()
    result['.'] = ('dir', root_stat.st_mode, root_stat.st_mtime_ns)
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                result[relative] = ('link', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                result[relative] = ('dir', info.st_mode, info.st_mtime_ns)
            else:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                result[relative] = (
                    'file', info.st_mode, info.st_size, info.st_mtime_ns, digest)
    return result


class InstallerSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix='rtc-installer-')
        self.addCleanup(self._temp.cleanup)
        self.tmp = Path(self._temp.name)
        self.repo = _copy_repo(self.tmp / 'legacy-source').resolve()
        self.source = self.repo / 'skills/report-to-crash-verify'
        self.home = self.tmp / 'home'
        self.home.mkdir()
        self.tools = self.tmp / 'fakebin'
        self.tools.mkdir()
        self.no_uv_tools = self.tmp / 'python-only-bin'
        self.no_uv_tools.mkdir()
        self.log = self.tmp / 'tool.log'
        self.runtime_shim = self.tmp / 'runtime-python-shim'
        _executable(self.runtime_shim, RUNTIME_SHIM)
        _executable(self.tools / 'uv', UV)
        _executable(self.no_uv_tools / 'python3', BOOTSTRAP)
        # A second bootstrap shim with fake uv available, to prove that a
        # failing uv run never falls back to venv + pip.
        self.bootstrap_with_uv = self.tools / 'bootstrap-python'
        _executable(self.bootstrap_with_uv, BOOTSTRAP)
        # Every sandbox test explicitly targets a temporary host install with
        # readable metadata; unset-host negatives remove it deliberately.
        self.dsh_install = self.tmp / 'fake-dsh-host'
        self.dsh_install.mkdir()
        (self.dsh_install / 'package.json').write_text(
            json.dumps({'name': '@deepseek-ai/dsh', 'version': '0.3.0-rc.4'}),
            encoding='utf-8')

    # -- environment and process helpers ---------------------------------
    def env(self, **updates):
        values = {
            'HOME': str(self.home),
            'PATH': f'{self.tools}:/usr/bin:/bin',
            'RTC_INSTALL_PYTHON': str(self.bootstrap_with_uv),
            'FAKE_REAL_PYTHON': str(REAL_PYTHON),
            'FAKE_RUNTIME_SHIM': str(self.runtime_shim),
            'FAKE_TOOL_LOG': str(self.log),
            'DSH_INSTALL_DIR': str(self.dsh_install),
            'PYTHONDONTWRITEBYTECODE': '1',
            'LC_ALL': 'C',
        }
        for key, value in updates.items():
            if value is None:
                values.pop(key, None)
            else:
                values[key] = str(value)
        return values

    def run_script(self, name='install.sh', *args, env=None, cwd=None):
        script = self.repo / name
        return subprocess.run(
            [str(script), *[str(arg) for arg in args]],
            cwd=str(cwd or self.tmp),
            env=self.env() if env is None else env,
            text=True,
            encoding='utf-8',
            capture_output=True,
            timeout=60,
        )

    def install(self, *args, env=None, cwd=None):
        return self.run_script('install.sh', *args, env=env, cwd=cwd)

    def uninstall(self, *args, env=None, cwd=None):
        return self.run_script('uninstall.sh', *args, env=env, cwd=cwd)

    def assert_ok(self, process):
        self.assertEqual(
            process.returncode, 0,
            f'stdout:\n{process.stdout}\nstderr:\n{process.stderr}')

    def assert_fails(self, process):
        self.assertNotEqual(
            process.returncode, 0,
            f'unexpected success:\n{process.stdout}\nstderr:\n{process.stderr}')

    def combined(self, process) -> str:
        return process.stdout + '\n' + process.stderr

    @property
    def state(self) -> Path:
        return self.home / STATE_NAME

    @property
    def manifest_path(self) -> Path:
        return self.state / 'install.json'

    @property
    def runtime(self) -> Path:
        return self.state / 'runtime/.venv'

    @property
    def config(self) -> Path:
        return self.state / 'config'

    @property
    def target(self) -> Path:
        return self.home / '.dsh/skills' / SKILL_NAME

    def manifest(self) -> dict:
        return json.loads(self.manifest_path.read_text(encoding='utf-8'))

    def tool_log(self) -> list[str]:
        if not self.log.exists():
            return []
        return self.log.read_text(encoding='utf-8').splitlines()

    def make_prepared_runtime(self, target: Path, *, marker: bool = False) -> None:
        (target / 'bin').mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.runtime_shim, target / 'bin/python')
        (target / 'bin/python').chmod(0o755)
        (target / 'pyvenv.cfg').write_text('uv = fake-prepared\n', encoding='utf-8')
        if marker:
            (target / 'owner-marker.json').write_text(
                json.dumps({'installation_id': 'old-installation'}),
                encoding='utf-8')

    def leftover_temp_names(self) -> list[str]:
        names = []
        platform_root = self.target.parent
        if platform_root.exists():
            names += [
                entry.name for entry in platform_root.iterdir()
                if entry.name.startswith(('.rtc-stage-', '.rtc-backup-', '.rtc-remove-'))
            ]
        runtime_root = self.runtime.parent
        if runtime_root.exists():
            names += [
                entry.name for entry in runtime_root.iterdir()
                if entry.name.startswith(('.venv.stage-', '.venv.backup-', '.venv.remove-'))
            ]
        return names


class ScriptContractTests(InstallerSandbox):
    def test_shell_scripts_are_posix_executable_and_parse(self):
        for path in (INSTALL, UNINSTALL):
            self.assertTrue(path.is_file(), path)
            self.assertTrue(os.access(path, os.X_OK), path)
            text = path.read_text(encoding='utf-8')
            self.assertTrue(text.startswith('#!/bin/sh\n'), path)
            checked = subprocess.run(
                ['bash', '-n', str(path)], text=True, capture_output=True, timeout=15)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            syntax = subprocess.run(
                ['/bin/sh', '-n', str(path)], text=True, capture_output=True, timeout=15)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_help_runs_outside_repo_and_unknown_platform_fails_closed(self):
        env = self.env(HOME=str(self.tmp / 'untouched-home'))
        for script in ('install.sh', 'uninstall.sh'):
            help_result = subprocess.run(
                [str(REPO / script), '--help'], cwd='/', env=env,
                text=True, capture_output=True, timeout=15)
            self.assertEqual(help_result.returncode, 0, help_result.stderr)
            self.assertIn('--platform', help_result.stdout)
            self.assertIn('--doctor' if script == 'install.sh' else '--home', help_result.stdout)
        for name, args in (
            ('install.sh', ('--platform', 'claude')),
            ('uninstall.sh', ('--platform', 'codex')),
        ):
            result = subprocess.run(
                [str(REPO / name), *args], cwd='/', env=env,
                text=True, capture_output=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('dsh', result.stderr)
            self.assertIn('unsupported', result.stderr.lower())
        bad = self.install('--doctor', '--dev')
        self.assert_fails(bad)
        self.assertIn('doctor', self.combined(bad).lower())
        self.assertFalse((self.tmp / 'untouched-home').exists())

    def test_dev_install_from_other_cwd_links_repo_and_records_manifest(self):
        subprocess.run(['git', 'init', '-q', str(self.repo)], check=True)
        subprocess.run(['git', '-C', str(self.repo), '-c', 'user.name=Fixture', '-c',
                        'user.email=fixture@example.invalid', 'commit', '--allow-empty',
                        '--no-gpg-sign', '-qm', 'legacy fixture'], check=True)
        unrelated_cwd = self.tmp / 'somewhere else'
        unrelated_cwd.mkdir()
        result = self.install('--platform', 'dsh', '--dev', cwd=unrelated_cwd)
        self.assert_ok(result)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(os.readlink(self.target), str(self.source))
        self.assertEqual(
            (self.target / 'SKILL.md').read_text(encoding='utf-8'),
            (self.source / 'SKILL.md').read_text(encoding='utf-8'))
        self.assertTrue(self.config.is_dir())
        self.assertTrue(self.runtime.is_dir())
        manifest = self.manifest()
        self.assertEqual(manifest['schema_version'], 1)
        self.assertEqual(manifest['platform'], 'dsh')
        self.assertEqual(manifest['mode'], 'dev')
        self.assertEqual(manifest['source_version'], '0.4.0')
        head = subprocess.run(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'],
            text=True, capture_output=True, timeout=15)
        if head.returncode == 0:
            self.assertEqual(manifest['source_commit'], head.stdout.strip())
        self.assertEqual(manifest['runtime_backend'], 'uv')
        self.assertEqual(manifest['python'], str(self.runtime / 'bin/python'))
        self.assertTrue(manifest['python_version'].startswith('3.'))
        self.assertEqual(manifest['runtime']['path'], str(self.runtime))
        self.assertTrue(manifest['runtime']['owned'])
        self.assertEqual(manifest['skill_path'], str(self.target))
        self.assertEqual(manifest['skill_kind'], 'symlink')
        self.assertEqual(manifest['skill_target'], str(self.source))
        self.assertEqual(
            manifest['owned_paths'], [str(self.target), str(self.runtime)])
        for field in ('installed_at', 'updated_at'):
            self.assertRegex(manifest[field], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')
        lines = self.tool_log()
        self.assertTrue(any(line.startswith('uv venv ') for line in lines), lines)
        pip_lines = [line for line in lines if line.startswith('uv pip install ')]
        self.assertEqual(len(pip_lines), 1, lines)
        self.assertIn(str(self.repo / 'requirements.txt'), pip_lines[0])
        self.assertTrue(any(str(self.runtime) in line or '.venv.stage-' in line
                            for line in lines if line.startswith('uv venv ')))
        self.assertEqual(self.leftover_temp_names(), [])
        # The installed entry is runnable with the recorded interpreter.  The
        # CLI has no --help; no arguments is its documented BAD_ARGUMENTS path.
        cli = subprocess.run(
            [manifest['python'], '-B', str(self.target / 'scripts/rtc.py')],
            env=self.env(), text=True, capture_output=True, timeout=20)
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(json.loads(cli.stdout)['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_wrappers_follow_relative_symlink_chain_from_other_cwd(self):
        links = self.tmp / 'links' / 'mid'
        links.mkdir(parents=True)
        bindir = self.tmp / 'linked-bin'
        bindir.mkdir()
        for name in ('install.sh', 'uninstall.sh'):
            hop = links / f'{name}-hop'
            hop.symlink_to(os.path.relpath(self.repo / name, links.resolve()))
            (bindir / name).symlink_to(os.path.relpath(hop, bindir))
        elsewhere = self.tmp / 'unrelated-cwd'
        elsewhere.mkdir()
        env = self.env()
        installed = subprocess.run(
            [str(bindir / 'install.sh'), '--platform', 'dsh', '--dev'],
            cwd=str(elsewhere), env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(installed)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(os.readlink(self.target), str(self.source))
        checked = subprocess.run(
            [str(bindir / 'install.sh'), '--platform', 'dsh', '--doctor', '--json'],
            cwd=str(elsewhere), env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(checked)
        self.assertTrue(json.loads(checked.stdout)['healthy'])
        removed = subprocess.run(
            [str(bindir / 'uninstall.sh'), '--platform', 'dsh'],
            cwd=str(elsewhere), env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(removed)
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.manifest_path.exists())

    def test_formal_install_copies_skill_and_is_independent_of_repo(self):
        repo_copy = _copy_repo(self.tmp / 'repo with spaces')
        result = subprocess.run(
            [str(repo_copy / 'install.sh'), '--platform', 'dsh'],
            cwd='/', env=self.env(), text=True, capture_output=True, timeout=60)
        self.assert_ok(result)
        self.assertTrue(self.target.is_dir())
        self.assertFalse(self.target.is_symlink())
        self.assertEqual(
            (self.target / 'SKILL.md').read_text(encoding='utf-8'),
            (repo_copy / 'skills/report-to-crash-verify/SKILL.md').read_text(encoding='utf-8'))
        self.assertFalse(any((self.target).rglob('__pycache__')))
        self.assertFalse((self.target / 'scripts/__pycache__').exists())
        manifest = self.manifest()
        self.assertEqual(manifest['mode'], 'copy')
        self.assertEqual(manifest['skill_kind'], 'directory')
        self.assertIsNone(manifest['skill_target'])
        self.assertRegex(manifest['skill_digest'], r'^sha256:[0-9a-f]{64}$')
        self.assertEqual(
            Path(manifest['source_repo']).resolve(), repo_copy.resolve())
        # Removing the source checkout must not alter the installed copy.
        shutil.rmtree(repo_copy)
        for relative in ('SKILL.md', 'scripts/rtc.py', 'schemas/finding.schema.json',
                         'templates/summary.html', 'config/defaults.yaml'):
            self.assertTrue((self.target / relative).is_file(), relative)
        cli = subprocess.run(
            [manifest['python'], '-B', str(self.target / 'scripts/rtc.py')],
            env=self.env(), text=True, capture_output=True, timeout=20)
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(json.loads(cli.stdout)['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_dev_and_formal_reruns_are_noops(self):
        for mode_args, label in ((('--dev',), 'dev'), ((), 'copy')):
            with self.subTest(mode=label):
                self._reset_home()
                first = self.install('--platform', 'dsh', *mode_args)
                self.assert_ok(first)
                before = self.manifest_path.stat()
                before_bytes = self.manifest_path.read_bytes()
                before_log = list(self.tool_log())
                runtime_stat = self.runtime.stat()
                second = self.install('--platform', 'dsh', *mode_args)
                self.assert_ok(second)
                after = self.manifest_path.stat()
                self.assertEqual(self.manifest_path.read_bytes(), before_bytes)
                self.assertEqual((after.st_ino, after.st_mtime_ns),
                                 (before.st_ino, before.st_mtime_ns))
                self.assertEqual(self.tool_log(), before_log)
                self.assertEqual(self.runtime.stat().st_ino, runtime_stat.st_ino)
                self.assertIn('no changes', second.stdout.lower())
                self.assertEqual(self.leftover_temp_names(), [])

    def test_switching_between_dev_and_copy_is_explicit_and_safe(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        first = self.manifest()
        log_after_first = list(self.tool_log())
        switched = self.install('--platform', 'dsh')
        self.assert_ok(switched)
        self.assertFalse(self.target.is_symlink())
        self.assertTrue(self.target.is_dir())
        copy_manifest = self.manifest()
        self.assertEqual(copy_manifest['mode'], 'copy')
        self.assertEqual(copy_manifest['installed_at'], first['installed_at'])
        self.assertEqual(copy_manifest['installation_id'], first['installation_id'])
        self.assertEqual(self.tool_log(), log_after_first)
        self.assertEqual(self.leftover_temp_names(), [])
        back = self.install('--platform', 'dsh', '--dev')
        self.assert_ok(back)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(os.readlink(self.target), str(self.source))
        dev_manifest = self.manifest()
        self.assertEqual(dev_manifest['mode'], 'dev')
        self.assertEqual(dev_manifest['installation_id'], first['installation_id'])
        self.assertEqual(self.leftover_temp_names(), [])

    def test_paths_with_spaces_and_shell_metacharacters_need_no_eval(self):
        hostile_home = self.tmp / 'home with spaces $(touch HACKED) & quotes'
        hostile_home.mkdir()
        platform_root = self.tmp / 'platform dir; touch HACKED2'
        env = self.env(HOME=str(hostile_home))
        result = self.install(
            '--platform', 'dsh', '--dev', '--platform-dir', str(platform_root), env=env)
        self.assert_ok(result)
        target = platform_root / SKILL_NAME
        self.assertTrue(target.is_symlink())
        manifest = json.loads(
            (hostile_home / STATE_NAME / 'install.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['skill_path'], str(target))
        self.assertFalse((self.tmp / 'HACKED').exists())
        self.assertFalse((self.tmp / 'HACKED2').exists())
        self.assertFalse((hostile_home / 'HACKED').exists())
        self.assert_ok(self.install(
            '--platform', 'dsh', '--doctor', '--platform-dir', str(platform_root), env=env))
        self.assert_ok(self.uninstall(
            '--platform', 'dsh', '--platform-dir', str(platform_root), env=env))
        self.assertFalse(os.path.lexists(target))
        self.assertFalse((self.tmp / 'HACKED').exists())

    def _reset_home(self):
        shutil.rmtree(self.home)
        self.home.mkdir()
        if self.log.exists():
            self.log.unlink()


class DoctorTests(InstallerSandbox):
    def test_rc_manifest_can_be_checked_upgraded_and_removed(self):
        self.assert_ok(self.install('--platform', 'dsh'))
        original = self.manifest()
        original['source_version'] = '0.4.0-rc.1'
        self.manifest_path.write_text(json.dumps(original), encoding='utf-8')
        before = _snapshot(self.home)
        self.assert_ok(self.install('--doctor', '--json'))
        self.assertEqual(_snapshot(self.home), before)
        self.assert_ok(self.install('--platform', 'dsh'))
        updated = self.manifest()
        self.assertEqual(updated['source_version'], '0.4.0')
        for key in ('installation_id', 'installed_at', 'schema_version', 'owned_paths'):
            self.assertEqual(updated[key], original[key])
        self.assert_ok(self.uninstall('--platform', 'dsh'))
        self.assertFalse(self.target.exists())

    def test_rc_manifest_direct_uninstall(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        rc = self.manifest()
        rc['source_version'] = '0.4.0-rc.1'
        self.manifest_path.write_text(json.dumps(rc), encoding='utf-8')
        self.assert_ok(self.uninstall('--platform', 'dsh'))
        self.assertFalse(self.target.is_symlink())

    def test_legacy_manifest_upgrade_preserves_identity(self):
        self.assert_ok(self.install('--platform', 'dsh'))
        original = self.manifest()
        original['source_version'] = '0.2.0'
        self.manifest_path.write_text(json.dumps(original), encoding='utf-8')
        before = _snapshot(self.home)
        self.assert_ok(self.install('--doctor', '--json'))
        self.assertEqual(_snapshot(self.home), before)
        self.assert_ok(self.install('--platform', 'dsh'))
        updated = self.manifest()
        self.assertEqual(updated['source_version'], '0.4.0')
        for key in ('installation_id', 'installed_at', 'schema_version'):
            self.assertEqual(updated[key], original[key])
        self.assert_ok(self.uninstall('--platform', 'dsh'))

    def test_legacy_manifest_direct_uninstall(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        legacy = self.manifest()
        legacy['source_version'] = '0.2.0'
        self.manifest_path.write_text(json.dumps(legacy), encoding='utf-8')
        self.assert_ok(self.uninstall('--platform', 'dsh'))
        self.assertFalse(self.target.is_symlink())

    def test_unknown_installer_version_never_changes_owned_files(self):
        for version in ('0.3.0', '9.9.9'):
            with self.subTest(version=version):
                self.home = self.tmp / ('home-' + version.replace('.', '-'))
                self.home.mkdir()
                self.assert_ok(self.install('--platform', 'dsh', '--dev'))
                future = self.manifest()
                future['source_version'] = version
                self.manifest_path.write_text(json.dumps(future), encoding='utf-8')
                before = _snapshot(self.home)
                self.assert_fails(self.install('--platform', 'dsh'))
                self.assert_fails(self.uninstall('--platform', 'dsh'))
                self.assertEqual(_snapshot(self.home), before)

    def test_doctor_is_read_only_json_and_readable_after_install(self):
        # Fresh home: unhealthy, and doctor must not create state.
        fresh = self.install('--platform', 'dsh', '--doctor', '--json')
        self.assert_fails(fresh)
        report = json.loads(fresh.stdout)
        self.assertFalse(report['healthy'])
        self.assertEqual(report['host_loaded']['status'], 'not_verified')
        self.assertFalse(self.state.exists())
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        before = _snapshot(self.home)
        # --platform is optional for doctor.
        result = self.install('--doctor', '--json')
        self.assert_ok(result)
        report = json.loads(result.stdout)
        self.assertTrue(report['healthy'])
        self.assertEqual(report['platform'], 'dsh')
        self.assertEqual(report['host_loaded']['status'], 'not_verified')
        names = {check['name'] for check in report['checks']}
        for expected in ('manifest', 'runtime.python', 'runtime.packages',
                         'cli.import', 'skill.registration', 'skill.templates',
                         'skill.config', 'skill.schemas', 'host.adaptation'):
            self.assertIn(expected, names)
        self.assertTrue(all(check['ok'] for check in report['checks']), report)
        self.assertEqual(_snapshot(self.home), before)
        readable = self.install('--doctor')
        self.assert_ok(readable)
        lowered = readable.stdout.lower()
        self.assertIn('healthy', lowered)
        self.assertIn('available', lowered)
        self.assertIn('not verified', lowered)
        self.assertIn('loaded', lowered)
        self.assertEqual(_snapshot(self.home), before)

    def test_doctor_accepts_formal_copy(self):
        repo_copy = _copy_repo(self.tmp / 'repo-copy')
        env = self.env()
        installed = subprocess.run(
            [str(repo_copy / 'install.sh'), '--platform', 'dsh'],
            cwd='/', env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(installed)
        before = _snapshot(self.home)
        checked = subprocess.run(
            [str(repo_copy / 'install.sh'), '--platform', 'dsh', '--doctor', '--json'],
            cwd='/', env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(checked)
        report = json.loads(checked.stdout)
        self.assertTrue(report['healthy'])
        self.assertEqual(_snapshot(self.home), before)
        # Running the installed CLI from the copy must not dirty its digest.
        manifest = json.loads(
            (self.home / STATE_NAME / 'install.json').read_text(encoding='utf-8'))
        cli = subprocess.run(
            [manifest['python'], '-B', str(self.target / 'scripts/rtc.py')],
            env=env, text=True, capture_output=True, timeout=20)
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(json.loads(cli.stdout)['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assert_ok(subprocess.run(
            [str(repo_copy / 'install.sh'), '--doctor', '--json'],
            cwd='/', env=env, text=True, capture_output=True, timeout=60))

    def test_doctor_reports_unhealthy_skill_runtime_and_manifest(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        original_link = os.readlink(self.target)
        # Wrong symlink target.
        self.target.unlink()
        outsider = self.tmp / 'outsider'
        outsider.mkdir()
        (outsider / 'SKILL.md').write_text('not ours', encoding='utf-8')
        self.target.symlink_to(outsider)
        broken = self.install('--doctor', '--json')
        self.assert_fails(broken)
        report = json.loads(broken.stdout)
        self.assertFalse(report['healthy'])
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['skill.registration']['ok'])
        self.assertEqual(report['host_loaded']['status'], 'not_verified')
        # Restore an owned link, then remove the runtime interpreter.
        self.target.unlink()
        self.target.symlink_to(original_link)
        runtime_python = self.runtime / 'bin/python'
        saved = self.tmp / 'saved-runtime-python'
        shutil.move(str(runtime_python), str(saved))
        broken = self.install('--doctor', '--json')
        self.assert_fails(broken)
        report = json.loads(broken.stdout)
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['runtime.python']['ok'])
        shutil.move(str(saved), str(runtime_python))
        self.assert_ok(self.install('--doctor', '--json'))
        # Unsupported manifest schema is unhealthy and never rewritten.
        manifest = self.manifest()
        manifest['schema_version'] = 999
        self.manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        raw = self.manifest_path.read_bytes()
        broken = self.install('--doctor', '--json')
        self.assert_fails(broken)
        report = json.loads(broken.stdout)
        self.assertFalse(report['healthy'])
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['manifest']['ok'])
        self.assertEqual(self.manifest_path.read_bytes(), raw)

    def test_doctor_compares_probed_python_version_and_backend_with_manifest(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        original = self.manifest_path.read_bytes()
        actual_version = '.'.join(str(part) for part in sys.version_info[:3])
        manifest = self.manifest()
        manifest['python_version'] = '3.99.99'
        manifest['runtime']['python_version'] = '3.99.99'
        self.manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        mismatch = self.install('--doctor', '--json')
        self.assert_fails(mismatch)
        report = json.loads(mismatch.stdout)
        self.assertFalse(report['healthy'])
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['runtime.python']['ok'])
        self.assertIn('3.99.99', checks['runtime.python']['detail'])
        self.assertIn(actual_version, checks['runtime.python']['detail'])
        # Restore the valid version record, then falsify only the backend.
        self.manifest_path.write_bytes(original)
        manifest = self.manifest()
        manifest['runtime_backend'] = 'venv'
        manifest['runtime']['backend'] = 'venv'
        self.manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        mismatch = self.install('--doctor', '--json')
        self.assert_fails(mismatch)
        report = json.loads(mismatch.stdout)
        self.assertFalse(report['healthy'])
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['runtime.backend']['ok'])
        self.assertIn('venv', checks['runtime.backend']['detail'])
        self.assertIn('uv', checks['runtime.backend']['detail'])
        self.manifest_path.write_bytes(original)
        self.assert_ok(self.install('--doctor', '--json'))


class ProbeIsolationTests(InstallerSandbox):
    def _hostile_cwd(self, *, with_distributions: bool = False):
        hostile = self.tmp / 'hostile-cwd'
        hostile.mkdir()
        marker = self.tmp / 'shadow-import-executed'
        executed = (
            'from pathlib import Path\n'
            f'Path({str(marker)!r}).write_text("executed", encoding="utf-8")\n'
        )
        (hostile / 'yaml').mkdir()
        (hostile / 'yaml' / '__init__.py').write_text(
            executed +
            'class YAMLError(Exception):\n'
            '    pass\n'
            'class SafeLoader:\n'
            '    pass\n'
            'MappingNode = ScalarNode = SequenceNode = object\n'
            'def safe_load(text):\n'
            '    return {"shadow": True}\n',
            encoding='utf-8')
        (hostile / 'yaml' / 'constructor.py').write_text(
            'class ConstructorError(Exception):\n    pass\n', encoding='utf-8')
        (hostile / 'jsonschema').mkdir()
        (hostile / 'jsonschema' / '__init__.py').write_text(
            executed +
            'class Draft202012Validator:\n'
            '    @staticmethod\n'
            '    def check_schema(document):\n'
            '        return None\n',
            encoding='utf-8')
        (hostile / 'jsonschema' / 'exceptions.py').write_text(
            'class ValidationError(Exception):\n    pass\n', encoding='utf-8')
        if with_distributions:
            for directory, name, version in (
                ('jsonschema-4.26.0.dist-info', 'jsonschema', '4.26.0'),
                ('PyYAML-6.0.5.dist-info', 'PyYAML', '6.0.5'),
            ):
                info = hostile / directory
                info.mkdir()
                (info / 'METADATA').write_text(
                    f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n',
                    encoding='utf-8')
        return hostile, marker

    def test_probes_ignore_malicious_cwd_modules_and_sanitize_environment(self):
        hostile, marker = self._hostile_cwd()
        env = self.env(PYTHONPATH=str(hostile))
        installed = self.install('--platform', 'dsh', '--dev', env=env, cwd=hostile)
        self.assert_ok(installed)
        self.assertFalse(marker.exists(), 'an installer probe imported a module from the caller cwd')
        checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env, cwd=hostile)
        self.assert_ok(checked)
        report = json.loads(checked.stdout)
        self.assertTrue(report['healthy'], report)
        self.assertFalse(marker.exists(), 'doctor imported a module from the caller cwd')

    def test_probe_children_drop_hostile_python_environment_overrides(self):
        if str(REPO) not in sys.path:
            sys.path.insert(0, str(REPO))
        from tools import install_skill
        child = install_skill._child_env(
            {
                'HOME': str(self.tmp / 'ignored-home'),
                'PATH': f'{self.tools}:/usr/bin:/bin',
                'PYTHONPATH': str(self.tmp / 'hostile-path'),
                'PYTHONHOME': str(self.tmp / 'hostile-home'),
                'PYTHONSTARTUP': str(self.tmp / 'hostile-startup.py'),
                'PYTHONUSERBASE': str(self.tmp / 'hostile-userbase'),
                'PYTHONINSPECT': '1',
                'PYTHONBREAKPOINT': 'hostile.breakpoint',
                'PYTHONSAFEPATH': '0',
                '__PYVENV_LAUNCHER__': '/hostile/launcher',
                'KEEP_ME': 'yes',
            },
            self.home)
        self.assertEqual(child['PYTHONSAFEPATH'], '1')
        self.assertEqual(child['PYTHONDONTWRITEBYTECODE'], '1')
        self.assertNotIn('PYTHONPATH', child)
        for name in ('PYTHONHOME', 'PYTHONSTARTUP', 'PYTHONUSERBASE',
                     'PYTHONINSPECT', 'PYTHONBREAKPOINT', '__PYVENV_LAUNCHER__'):
            self.assertNotIn(name, child)
        self.assertEqual(child['HOME'], str(self.home))
        self.assertEqual(child['KEEP_ME'], 'yes')

    def test_shadow_modules_in_cwd_cannot_satisfy_doctor_or_execute(self):
        hostile, marker = self._hostile_cwd(with_distributions=True)
        self.assert_ok(self.install('--platform', 'dsh'))
        runtime_python = self.runtime / 'bin/python'
        saved = self.tmp / 'saved-runtime-python'
        shutil.move(str(runtime_python), str(saved))
        no_site = self.tmp / 'no-site-python'
        _executable(no_site, _script([
            '#!/bin/sh',
            'exec "$FAKE_REAL_PYTHON" -S "$@"',
        ]))
        shutil.copyfile(no_site, runtime_python)
        runtime_python.chmod(0o755)
        env = self.env(PYTHONPATH=str(hostile))
        checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env, cwd=hostile)
        self.assert_fails(checked)
        report = json.loads(checked.stdout)
        self.assertFalse(report['healthy'], report)
        checks = {check['name']: check for check in report['checks']}
        self.assertFalse(checks['runtime.packages']['ok'])
        self.assertFalse(marker.exists(), 'doctor accepted shadow modules from the caller cwd')


class UninstallAndOwnershipTests(InstallerSandbox):
    def _write_user_state(self):
        self.config.mkdir(parents=True, exist_ok=True)
        user_config = self.config / 'settings.yaml'
        user_config.write_text('mode: auto\n', encoding='utf-8')
        project = self.tmp / 'user-project'
        history = project / STATE_NAME / 'runs/RUN-1/state.json'
        history.parent.mkdir(parents=True, exist_ok=True)
        history.write_text('{"keep": true}\n', encoding='utf-8')
        sibling = self.home / '.dsh/skills/other-skill.md'
        sibling.parent.mkdir(parents=True, exist_ok=True)
        sibling.write_text('user skill\n', encoding='utf-8')
        return user_config, history, sibling

    def test_uninstall_removes_only_owned_targets_and_preserves_user_files(self):
        for mode_args, label in ((('--dev',), 'dev'), ((), 'formal')):
            with self.subTest(mode=label):
                shutil.rmtree(self.home)
                self.home.mkdir()
                if self.log.exists():
                    self.log.unlink()
                self.assert_ok(self.install('--platform', 'dsh', *mode_args))
                user_config, history, sibling = self._write_user_state()
                if label == 'formal':
                    # Config was created by the first install; add a file after.
                    user_config.write_text('mode: auto\n', encoding='utf-8')
                result = self.uninstall('--platform', 'dsh')
                self.assert_ok(result)
                self.assertFalse(os.path.lexists(self.target))
                self.assertFalse(self.runtime.exists())
                self.assertFalse(self.manifest_path.exists())
                self.assertEqual(user_config.read_text(encoding='utf-8'), 'mode: auto\n')
                self.assertEqual(history.read_text(encoding='utf-8'), '{"keep": true}\n')
                self.assertEqual(sibling.read_text(encoding='utf-8'), 'user skill\n')
                self.assertEqual(self.leftover_temp_names(), [])
                # A second uninstall is a harmless no-op.
                again = self.uninstall('--platform', 'dsh')
                self.assert_ok(again)
                self.assertIn('nothing', again.stdout.lower())
                self.assertTrue(user_config.is_file())

    def test_noop_uninstall_does_not_create_state_dir_or_lock(self):
        result = self.uninstall('--platform', 'dsh')
        self.assert_ok(result)
        self.assertIn('nothing', result.stdout.lower())
        self.assertFalse(os.path.lexists(self.state))
        # A state directory holding only preserved user config is also a no-op:
        # neither the directory nor a lock file may be created or modified.
        (self.state / 'config').mkdir(parents=True)
        user_config = self.state / 'config' / 'settings.yaml'
        user_config.write_text('mode: auto\n', encoding='utf-8')
        before = _snapshot(self.home)
        again = self.uninstall('--platform', 'dsh')
        self.assert_ok(again)
        self.assertIn('nothing', again.stdout.lower())
        self.assertEqual(_snapshot(self.home), before)
        self.assertFalse(os.path.lexists(self.state / 'install.lock'))
        self.assertEqual(user_config.read_text(encoding='utf-8'), 'mode: auto\n')

    def test_unknown_existing_target_is_never_overwritten_or_deleted(self):
        for kind in ('directory', 'symlink'):
            with self.subTest(kind=kind):
                shutil.rmtree(self.home)
                self.home.mkdir()
                self.target.parent.mkdir(parents=True)
                outsider = self.tmp / f'outsider-{kind}'
                if outsider.exists():
                    shutil.rmtree(outsider)
                outsider.mkdir()
                (outsider / 'SKILL.md').write_text('user-owned\n', encoding='utf-8')
                if kind == 'directory':
                    self.target.mkdir()
                    (self.target / 'SKILL.md').write_text('user-owned\n', encoding='utf-8')
                else:
                    self.target.symlink_to(outsider)
                for args in (('--dev',), ()):
                    result = self.install('--platform', 'dsh', *args)
                    self.assert_fails(result)
                    self.assertIn('refus', self.combined(result).lower())
                    self.assertTrue(os.path.lexists(self.target))
                    self.assertFalse(self.manifest_path.exists())
                    self.assertFalse(self.runtime.exists())
                removed = self.uninstall('--platform', 'dsh')
                self.assert_fails(removed)
                self.assertIn('refus', self.combined(removed).lower())
                self.assertTrue(os.path.lexists(self.target))
                self.assertFalse(self.manifest_path.exists())

    def test_modified_owned_copy_or_replaced_link_fails_safe(self):
        # Formal copy modified by the user.
        self.assert_ok(self.install('--platform', 'dsh'))
        manifest_before = self.manifest_path.read_bytes()
        runtime_stat = self.runtime.stat()
        extra = self.target / 'user-notes.txt'
        extra.write_text('do not delete\n', encoding='utf-8')
        for args in ((), ('--dev',)):
            result = self.install('--platform', 'dsh', *args)
            self.assert_fails(result)
            self.assertIn('modified', self.combined(result).lower())
            self.assertEqual(self.manifest_path.read_bytes(), manifest_before)
            self.assertTrue(extra.is_file())
        refused = self.uninstall('--platform', 'dsh')
        self.assert_fails(refused)
        self.assertIn('modified', self.combined(refused).lower())
        self.assertEqual(self.manifest_path.read_bytes(), manifest_before)
        self.assertTrue(extra.is_file())
        self.assertTrue(self.runtime.exists())
        self.assertEqual(self.runtime.stat().st_ino, runtime_stat.st_ino)

    def test_replaced_dev_link_is_not_unlinked(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        manifest_before = self.manifest_path.read_bytes()
        self.target.unlink()
        outsider = self.tmp / 'someone-else'
        outsider.mkdir()
        (outsider / 'SKILL.md').write_text('theirs', encoding='utf-8')
        self.target.symlink_to(outsider)
        for action in (
            lambda: self.install('--platform', 'dsh', '--dev'),
            lambda: self.install('--platform', 'dsh'),
            lambda: self.uninstall('--platform', 'dsh'),
        ):
            result = action()
            self.assert_fails(result)
            self.assertIn('refus', self.combined(result).lower())
            self.assertTrue(self.target.is_symlink())
            self.assertEqual(os.readlink(self.target), str(outsider))
            self.assertEqual(self.manifest_path.read_bytes(), manifest_before)
            self.assertTrue(self.runtime.is_dir())

    def test_preexisting_healthy_runtime_is_reused_but_not_owned_or_deleted(self):
        self.make_prepared_runtime(self.runtime)
        result = self.install('--platform', 'dsh')
        self.assert_ok(result)
        manifest = self.manifest()
        self.assertFalse(manifest['runtime']['owned'])
        self.assertEqual(manifest['owned_paths'], [str(self.target)])
        self.assertEqual(self.tool_log(), [])
        self.assertTrue(self.runtime.is_dir())
        self.assertFalse((self.runtime / '.report-to-crash-verify-owner.json').exists())
        self.assert_ok(self.install('--doctor', '--json'))
        self.assert_ok(self.uninstall('--platform', 'dsh'))
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.manifest_path.exists())
        self.assertTrue((self.runtime / 'bin/python').is_file())

    def test_unhealthy_preexisting_runtime_is_not_modified(self):
        self.make_prepared_runtime(self.runtime)
        (self.runtime / 'bin/python').unlink()
        before = _snapshot(self.runtime)
        result = self.install('--platform', 'dsh', '--dev')
        self.assert_fails(result)
        self.assertIn('refus', self.combined(result).lower())
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.manifest_path.exists())
        self.assertEqual(_snapshot(self.runtime), before)
        self.assertEqual(self.tool_log(), [])

    def test_platform_manifest_mismatch_and_bad_home_paths_fail_closed(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        manifest_before = self.manifest_path.read_bytes()
        other_root = self.tmp / 'other-platform-root'
        result = self.install(
            '--platform', 'dsh', '--doctor', '--platform-dir', str(other_root), '--json')
        self.assert_fails(result)
        self.assertIn('different', result.stdout.lower() + result.stderr.lower())
        refused = self.uninstall(
            '--platform', 'dsh', '--platform-dir', str(other_root))
        self.assert_fails(refused)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(self.manifest_path.read_bytes(), manifest_before)
        # A symlinked manifest is not accepted as our ownership record.
        forged = self.tmp / 'forged-manifest.json'
        shutil.copyfile(self.manifest_path, forged)
        self.manifest_path.unlink()
        self.manifest_path.symlink_to(forged)
        self.assert_fails(self.uninstall('--platform', 'dsh'))
        self.assertTrue(self.target.is_symlink())
        self.assert_fails(self.install('--platform', 'dsh', '--dev'))

    def test_modified_runtime_ownership_marker_blocks_uninstall_and_upgrade(self):
        self.assert_ok(self.install('--platform', 'dsh', '--dev'))
        manifest_before = self.manifest_path.read_bytes()
        marker = self.runtime / '.report-to-crash-verify-owner.json'
        self.assertTrue(marker.is_file())
        marker.write_text('{"installation_id": "someone-else"}\n', encoding='utf-8')
        for action in (
            lambda: self.uninstall('--platform', 'dsh'),
            lambda: self.install('--platform', 'dsh', '--dev'),
            lambda: self.install('--platform', 'dsh'),
        ):
            result = action()
            self.assert_fails(result)
            self.assertIn('marker', self.combined(result).lower())
            self.assertEqual(self.manifest_path.read_bytes(), manifest_before)
            self.assertTrue(self.target.is_symlink())
            self.assertTrue(self.runtime.is_dir())
        unhealthy = self.install('--platform', 'dsh', '--doctor', '--json')
        self.assert_fails(unhealthy)
        report = json.loads(unhealthy.stdout)
        self.assertFalse(report['healthy'])


class SourceIntegrityTests(InstallerSandbox):
    def test_legacy_fixture_survives_checkout_version_change(self):
        path = self.source / 'scripts/run_store.py'
        path.write_text('RTC_VERSION = "0.6.0-rc.2"\n')
        with mock.patch.dict(globals(), REPO=self.repo):
            simulated = _copy_repo(self.tmp / 'new-checkout')
        store = simulated / 'skills/report-to-crash-verify/scripts/run_store.py'
        self.assertEqual(store.read_text(), "RTC_VERSION = '0.4.0'\n")

    def test_legacy_installer_rejects_portable_checkout_before_writes(self):
        for extra in ([], ['--dev']):
            process = subprocess.run([str(INSTALL), '--platform', 'dsh', *extra],
                                     cwd=self.tmp, env=self.env(), text=True, capture_output=True, timeout=60)
            self.assertEqual(process.returncode, 2, process.stdout)
            self.assertIn('RTC_VERSION', process.stderr)
            self.assertFalse(self.target.exists())
            self.assertFalse(self.runtime.exists())

    def test_formal_copy_rejects_symlinks_in_skill_source(self):
        outside_file = self.tmp / 'outside-skill-secret.txt'
        outside_file.write_text('not part of the skill\n', encoding='utf-8')
        outside_dir = self.tmp / 'outside-skill-dir'
        outside_dir.mkdir()
        (outside_dir / 'leak.txt').write_text('not part of the skill\n', encoding='utf-8')
        for kind, relative, target in (
            ('file', 'references/linked.md', outside_file),
            ('directory', 'linked-references', outside_dir),
        ):
            with self.subTest(kind=kind):
                if self.log.exists():
                    self.log.unlink()
                repo_copy = _copy_repo(self.tmp / f'linked-skill-repo-{kind}')
                link = repo_copy / 'skills/report-to-crash-verify' / relative
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(target)
                result = subprocess.run(
                    [str(repo_copy / 'install.sh'), '--platform', 'dsh'],
                    cwd=str(self.tmp), env=self.env(), text=True, capture_output=True, timeout=60)
                self.assert_fails(result)
                output = self.combined(result).lower()
                self.assertIn('symbolic link', output)
                self.assertFalse(self.manifest_path.exists())
                self.assertFalse(os.path.lexists(self.target))
                self.assertFalse(self.runtime.exists())
                self.assertFalse(os.path.lexists(self.state))
                self.assertEqual(self.tool_log(), [])


class BackendTests(InstallerSandbox):
    def test_uv_missing_uses_venv_then_pip_without_network(self):
        env = self.env(
            PATH=f'{self.no_uv_tools}:/usr/bin:/bin',
            RTC_INSTALL_PYTHON=None,
        )
        result = self.install('--platform', 'dsh', env=env)
        self.assert_ok(result)
        manifest = self.manifest()
        self.assertEqual(manifest['runtime_backend'], 'venv')
        self.assertTrue(manifest['runtime']['owned'])
        lines = self.tool_log()
        self.assertTrue(any(' -m venv ' in line for line in lines), lines)
        self.assertTrue(any(line.startswith('pip -m pip install ') for line in lines), lines)
        pip_line = next(line for line in lines if line.startswith('pip -m pip install '))
        self.assertIn(str(self.repo / 'requirements.txt'), pip_line)
        self.assertFalse(any(line.startswith('uv ') for line in lines), lines)
        self.assertTrue(self.target.is_dir())
        self.assertFalse(self.target.is_symlink())
        self.assertTrue((self.target / 'SKILL.md').is_file())
        before = _snapshot(self.home)
        self.assert_ok(self.install('--platform', 'dsh', '--doctor', '--json', env=env))
        self.assertEqual(_snapshot(self.home), before)

    def test_uv_present_but_failing_reports_original_error_without_fallback(self):
        for stage in ('venv', 'pip'):
            with self.subTest(stage=stage):
                shutil.rmtree(self.home)
                self.home.mkdir()
                if self.log.exists():
                    self.log.unlink()
                env = self.env(FAKE_UV_FAIL_ON=stage)
                result = self.install('--platform', 'dsh', '--dev', env=env)
                self.assert_fails(result)
                output = self.combined(result)
                self.assertIn('FAKE_UV_ORIGINAL_ERROR', output)
                self.assertIn(f'uv {stage} refused', output)
                self.assertIn('42', output)
                self.assertFalse(self.target.is_symlink())
                self.assertFalse(self.manifest_path.exists())
                self.assertEqual(self.leftover_temp_names(), [])
                lines = self.tool_log()
                self.assertFalse(any(' -m venv ' in line for line in lines), lines)
                self.assertFalse(any(line.startswith('pip ') for line in lines), lines)
        # No state at all was created by the failed first attempts.
        self.assertFalse(self.manifest_path.exists())

    def test_venv_backend_failure_reports_original_error_without_fallback(self):
        for flag in ('FAKE_VENV_FAIL', 'FAKE_PIP_FAIL'):
            with self.subTest(flag=flag):
                shutil.rmtree(self.home)
                self.home.mkdir()
                if self.log.exists():
                    self.log.unlink()
                env = self.env(
                    PATH=f'{self.no_uv_tools}:/usr/bin:/bin',
                    RTC_INSTALL_PYTHON=None,
                )
                env[flag] = '1'
                result = self.install('--platform', 'dsh', '--dev', env=env)
                self.assert_fails(result)
                output = self.combined(result)
                self.assertIn('ORIGINAL_ERROR', output)
                self.assertFalse(self.target.is_symlink())
                self.assertFalse(self.manifest_path.exists())
                self.assertEqual(self.leftover_temp_names(), [])

    def test_unpinned_or_missing_requirements_fail_before_any_change(self):
        for requirements, expected in (
            ('jsonschema==4.26.0\nPyYAML>=6.0\n', 'pin'),
            ('jsonschema==4.26.0\n', 'PyYAML'),
            ('', 'empty'),
        ):
            with self.subTest(requirements=requirements):
                repo_copy = _copy_repo(self.tmp / f'unpinned-{len(requirements)}')
                (repo_copy / 'requirements.txt').write_text(requirements, encoding='utf-8')
                result = subprocess.run(
                    [str(repo_copy / 'install.sh'), '--platform', 'dsh', '--dev'],
                    cwd='/', env=self.env(), text=True, capture_output=True, timeout=30)
                self.assert_fails(result)
                self.assertIn(expected.lower(), self.combined(result).lower())
                self.assertFalse(self.manifest_path.exists())
                self.assertFalse(os.path.lexists(self.target))
                self.assertEqual(self.tool_log(), [])


class TransactionRollbackTests(InstallerSandbox):
    def _module(self):
        if str(REPO) not in sys.path:
            sys.path.insert(0, str(REPO))
        from tools import install_skill
        return install_skill

    def test_source_digest_failure_does_not_stage_or_leave_an_orphan_runtime(self):
        module = self._module()
        env = self.env()
        before_log = list(self.tool_log())
        with mock.patch.object(
                module, 'tree_digest',
                side_effect=module.InstallerError('injected source digest failure')):
            with self.assertRaises(module.InstallerError) as caught:
                module.install(
                    home=str(self.home), repo=str(self.repo), dev=False,
                    platform='dsh', env=env)
        self.assertIn('injected source digest failure', str(caught.exception))
        self.assertEqual(self.tool_log(), before_log)
        self.assertFalse(self.runtime.exists())
        self.assertEqual(self.leftover_temp_names(), [])
        self.assertFalse(os.path.lexists(self.target))

    def test_manifest_write_failure_on_first_install_rolls_back_everything(self):
        module = self._module()
        env = self.env()
        with mock.patch.object(
                module, '_write_manifest_atomic',
                side_effect=OSError('injected manifest write failure')):
            with self.assertRaises(module.InstallerError) as caught:
                module.install(
                    home=str(self.home), repo=str(self.repo), dev=False,
                    platform='dsh', env=env)
        self.assertIn('injected manifest write failure', str(caught.exception))
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.runtime.exists())
        self.assertFalse(self.manifest_path.exists())
        self.assertEqual(self.leftover_temp_names(), [])
        # A following real install still succeeds cleanly.
        result = self.install('--platform', 'dsh')
        self.assert_ok(result)
        self.assertTrue(self.target.is_dir())

    def test_failed_upgrade_restores_old_skill_runtime_and_manifest(self):
        module = self._module()
        repo_a = _copy_repo(self.tmp / 'repo-upgrade')
        skill_a = repo_a / 'skills/report-to-crash-verify'
        (skill_a / 'revision.txt').write_text('version one\n', encoding='utf-8')
        env = self.env()
        first = subprocess.run(
            [str(repo_a / 'install.sh'), '--platform', 'dsh'],
            cwd='/', env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(first)
        old_manifest_bytes = self.manifest_path.read_bytes()
        old_manifest = self.manifest()
        old_digest = old_manifest['skill_digest']
        # Make the owned old runtime unhealthy (marker intact) so an upgrade
        # must stage and swap in a new runtime as well as a new skill copy.
        (self.runtime / 'bin/python').unlink()
        (self.runtime / 'old-runtime-sentinel').write_text('old runtime\n', encoding='utf-8')
        # Change the source skill so the copied tree differs from the old one.
        (skill_a / 'revision.txt').write_text('version two\n', encoding='utf-8')
        before_log = len(self.tool_log())
        with mock.patch.object(
                module, '_write_manifest_atomic',
                side_effect=OSError('injected manifest write failure')):
            with self.assertRaises(module.InstallerError) as caught:
                module.install(
                    home=str(self.home), repo=str(repo_a), dev=False,
                    platform='dsh', env=env)
        self.assertIn('injected manifest write failure', str(caught.exception))
        self.assertEqual(self.manifest_path.read_bytes(), old_manifest_bytes)
        self.assertEqual((self.target / 'revision.txt').read_text(encoding='utf-8'), 'version one\n')
        self.assertEqual(module.tree_digest(self.target), old_digest)
        self.assertEqual(
            (self.runtime / 'old-runtime-sentinel').read_text(encoding='utf-8'),
            'old runtime\n')
        self.assertFalse((self.runtime / 'bin/python').exists())
        self.assertTrue(any(line.startswith('uv venv ') for line in self.tool_log()[before_log:]))
        self.assertEqual(self.leftover_temp_names(), [])
        # After the failed manifest write the original installation is still
        # owned, so switching modes can still proceed safely.
        switched = subprocess.run(
            [str(repo_a / 'install.sh'), '--platform', 'dsh', '--dev'],
            cwd='/', env=env, text=True, capture_output=True, timeout=60)
        self.assert_ok(switched)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(os.readlink(self.target), str(skill_a.resolve()))


class DshAdapterTests(InstallerSandbox):
    def _dsh(self):
        if str(REPO) not in sys.path:
            sys.path.insert(0, str(REPO))
        from tools.platforms import dsh
        return dsh

    def _fake_install(self, name='@deepseek-ai/dsh', version='0.3.0-rc.4'):
        install_dir = self.tmp / 'fake-dsh-install'
        install_dir.mkdir(exist_ok=True)
        (install_dir / 'package.json').write_text(
            json.dumps({'name': name, 'version': version}), encoding='utf-8')
        return install_dir

    def _make_bundle(self, *, name='Fake DSH.app', version='0.3.0-rc.4',
                     plist_mode='valid', archive=True):
        bundle = self.tmp / name
        contents = bundle / 'Contents'
        resources = contents / 'Resources'
        resources.mkdir(parents=True, exist_ok=True)
        archive_path = resources / 'app.asar'
        if archive:
            archive_path.write_bytes(b'fake-asar-bundle-header')
        plist_path = contents / 'Info.plist'
        if plist_mode == 'valid':
            payload = {
                'CFBundleIdentifier': 'com.deepseek.dsh',
                'CFBundleName': 'DeepSeek Harness',
            }
            if version is not None:
                payload['CFBundleShortVersionString'] = version
            with open(plist_path, 'wb') as handle:
                plistlib.dump(payload, handle)
        elif plist_mode == 'corrupt':
            plist_path.write_bytes(b'this is not a property list')
        elif plist_mode == 'missing_version':
            with open(plist_path, 'wb') as handle:
                plistlib.dump(
                    {'CFBundleIdentifier': 'com.deepseek.dsh', 'CFBundleName': 'DeepSeek Harness'},
                    handle)
        packaged = archive_path / 'dsh/node_modules/@deepseek-ai/dsh'
        return bundle, archive_path, plist_path, packaged

    def test_unsupported_dsh_version_or_package_mismatch_fails_closed(self):
        install_dir = self._fake_install(version='0.2.9')
        env = self.env(DSH_INSTALL_DIR=str(install_dir))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(result)
        output = self.combined(result)
        self.assertIn('0.2.9', output)
        self.assertIn('0.3.0-rc.4', output)
        self.assertIn('verified', output.lower())
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.manifest_path.exists())
        self.assertEqual(self.tool_log(), [])
        wrong_name = self._fake_install(name='@example/not-dsh', version='0.3.0-rc.4')
        env = self.env(DSH_INSTALL_DIR=str(wrong_name))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(result)
        self.assertIn('@deepseek-ai/dsh', self.combined(result))
        self.assertFalse(self.manifest_path.exists())

    def test_verified_dsh_install_and_clean_profile_are_accepted(self):
        install_dir = self._fake_install()
        profile = self.tmp / 'fake-profile'
        profile.mkdir()
        (profile / 'cordis.patch.yml').write_text(
            '# unrelated profile settings\n- name: some-other-plugin\n', encoding='utf-8')
        (profile / 'package.json').write_text('{"dsh":{"profile":{"bundles":[]}}}\n', encoding='utf-8')
        env = self.env(DSH_INSTALL_DIR=str(install_dir), DSH_PROFILE_DIR=str(profile))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_ok(result)
        manifest = self.manifest()
        self.assertEqual(manifest['verified_dsh_version'], '0.3.0-rc.4')
        self.assertEqual(manifest['host_check']['dsh_version'], '0.3.0-rc.4')
        self.assertTrue(manifest['host_check']['dsh_version_readable'])
        self.assertIn(str(install_dir / 'package.json'), manifest['host_check']['version_source'])
        self.assertTrue(self.target.is_symlink())
        checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env)
        self.assert_ok(checked)
        self.assertTrue(json.loads(checked.stdout)['healthy'])

    def test_profile_customizing_skill_discovery_fails_closed(self):
        install_dir = self._fake_install()
        profile = self.tmp / 'custom-profile'
        profile.mkdir()
        (profile / 'cordis.patch.yml').write_text(
            '- name: "@deepseek-ai/dsh-skill-filesystem"\n'
            '  config:\n'
            '    dshHome: /somewhere/else\n'
            '    includeDefaultRoots: false\n',
            encoding='utf-8')
        env = self.env(DSH_INSTALL_DIR=str(install_dir), DSH_PROFILE_DIR=str(profile))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(result)
        output = self.combined(result)
        self.assertIn('skill', output.lower())
        self.assertIn('profile', output.lower())
        self.assertFalse(os.path.lexists(self.target))
        self.assertFalse(self.manifest_path.exists())

    def test_unreadable_or_missing_dsh_install_and_profile_fail_closed(self):
        missing_install = self.tmp / 'missing-dsh-install'
        env = self.env(DSH_INSTALL_DIR=str(missing_install))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(result)
        self.assertIn('cannot be verified', self.combined(result))
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse(os.path.lexists(self.target))
        install_dir = self._fake_install()
        env = self.env(
            DSH_INSTALL_DIR=str(install_dir),
            DSH_PROFILE_DIR=str(self.tmp / 'missing-profile'))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(result)
        self.assertIn('profile', self.combined(result).lower())
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse(os.path.lexists(self.target))

    def test_packaged_asar_install_reads_real_bundle_metadata_read_only(self):
        bundle, archive, plist, packaged = self._make_bundle()
        before = _snapshot(bundle)
        env = self.env(DSH_INSTALL_DIR=str(packaged))
        result = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_ok(result)
        manifest = self.manifest()
        host = manifest['host_check']
        self.assertEqual(manifest['verified_dsh_version'], '0.3.0-rc.4')
        self.assertEqual(host['dsh_version'], '0.3.0-rc.4')
        self.assertTrue(host['dsh_version_readable'])
        self.assertIn(str(plist), host['version_source'])
        self.assertIn('CFBundleShortVersionString', host['version_source'])
        self.assertNotIn('pinned verification baseline', host['version_source'])
        self.assertEqual(host['dsh_bundle_archive'], str(archive))
        self.assertEqual(host['dsh_metadata_path'], str(plist))
        self.assertEqual(_snapshot(bundle), before)
        checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env)
        self.assert_ok(checked)
        report = json.loads(checked.stdout)
        self.assertTrue(report['healthy'], report)
        self.assertEqual(_snapshot(bundle), before)

    def test_unset_or_nonexistent_dsh_install_dir_fails_closed(self):
        cases = (
            ('unset', self.env(DSH_INSTALL_DIR=None)),
            ('blank', self.env(DSH_INSTALL_DIR='   ')),
            ('nonexistent-normal', self.env(DSH_INSTALL_DIR=str(self.tmp / 'missing-dsh-install'))),
            ('nonexistent-asar', self.env(DSH_INSTALL_DIR=str(
                self.tmp / 'Missing.app/Contents/Resources/app.asar/dsh/node_modules/@deepseek-ai/dsh'))),
        )
        for label, env in cases:
            with self.subTest(scenario=label):
                result = self.install('--platform', 'dsh', '--dev', env=env)
                self.assert_fails(result)
                output = self.combined(result)
                self.assertIn('cannot be verified', output)
                self.assertFalse(self.manifest_path.exists())
                self.assertFalse(os.path.lexists(self.target))
                self.assertFalse(self.log.exists())
                self.assertFalse(os.path.lexists(self.state))
                checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env)
                self.assert_fails(checked)
                report = json.loads(checked.stdout)
                self.assertFalse(report['healthy'])
                checks = {check['name']: check for check in report['checks']}
                self.assertFalse(checks['host.adaptation']['ok'])
                self.assertEqual(report['host_loaded']['status'], 'not_verified')
                self.assertFalse(os.path.lexists(self.state))

    def test_packaged_bundle_metadata_negatives_fail_closed(self):
        cases = (
            ('mismatched-version', {'version': '0.3.0-rc.3'}, '0.3.0-rc.3'),
            ('missing-plist', {'plist_mode': 'missing'}, None),
            ('corrupt-plist', {'plist_mode': 'corrupt'}, None),
            ('missing-version-key', {'plist_mode': 'missing_version'}, None),
            ('missing-archive', {'archive': False}, None),
        )
        for label, options, actual in cases:
            with self.subTest(scenario=label):
                _bundle, _archive, _plist, packaged = self._make_bundle(
                    name=f'{label}.app', **options)
                env = self.env(DSH_INSTALL_DIR=str(packaged))
                result = self.install('--platform', 'dsh', '--dev', env=env)
                self.assert_fails(result)
                output = self.combined(result)
                self.assertIn('cannot be verified', output)
                if actual is not None:
                    self.assertIn(actual, output)
                    self.assertIn('0.3.0-rc.4', output)
                self.assertFalse(self.manifest_path.exists())
                self.assertFalse(os.path.lexists(self.target))
                self.assertFalse(self.log.exists())
                self.assertFalse(os.path.lexists(self.state))
                checked = self.install('--platform', 'dsh', '--doctor', '--json', env=env)
                self.assert_fails(checked)
                report = json.loads(checked.stdout)
                self.assertFalse(report['healthy'])
                checks = {check['name']: check for check in report['checks']}
                self.assertFalse(checks['host.adaptation']['ok'])
                self.assertEqual(report['host_loaded']['status'], 'not_verified')
                self.assertFalse(os.path.lexists(self.state))

    def test_host_verification_failures_report_platform_unverified(self):
        dsh = self._dsh()
        bad_install = self._fake_install(version='0.2.9')
        _bundle, _archive, _plist, packaged = self._make_bundle(
            name='Mismatch.app', version='0.2.9')
        for label, env in (
            ('unset', self.env(DSH_INSTALL_DIR=None)),
            ('missing-normal', self.env(DSH_INSTALL_DIR=str(self.tmp / 'no-such-package'))),
            ('missing-asar', self.env(DSH_INSTALL_DIR=str(
                self.tmp / 'No Bundle.app/Contents/Resources/app.asar/node_modules/@deepseek-ai/dsh'))),
            ('unsupported-normal', self.env(DSH_INSTALL_DIR=str(bad_install))),
            ('mismatched-bundle', self.env(DSH_INSTALL_DIR=str(packaged))),
        ):
            with self.subTest(scenario=label):
                platform = dsh.resolve(self.home, env=env)
                with self.assertRaises(dsh.PlatformError) as caught:
                    dsh.inspect_host(platform, env)
                self.assertEqual(caught.exception.code, 'PLATFORM_UNVERIFIED')

    def test_dsh_home_env_and_explicit_overrides_resolve_official_skill_root(self):
        custom_home = self.home / 'custom-dsh-home'
        env = self.env(DSH_HOME=str(custom_home))
        self.assert_ok(self.install('--platform', 'dsh', '--dev', env=env))
        self.assertEqual(
            os.readlink(custom_home / 'skills' / SKILL_NAME), str(self.source))
        manifest = self.manifest()
        self.assertEqual(manifest['platform_root'], str(custom_home / 'skills'))
        self.assertEqual(manifest['skill_path'], str(custom_home / 'skills' / SKILL_NAME))
        self.assert_ok(self.install('--platform', 'dsh', '--doctor', '--json', env=env))
        self.assert_ok(self.uninstall('--platform', 'dsh', env=env))
        self.assertFalse(os.path.lexists(custom_home / 'skills' / SKILL_NAME))
        # An ambient DSH_HOME outside the selected HOME is not honored on its
        # own: it could redirect a sandboxed HOME into another profile.
        sibling_dsh = self.tmp / 'sibling-custom-dsh-home'
        env = self.env(DSH_HOME=str(sibling_dsh))
        refused = self.install('--platform', 'dsh', '--dev', env=env)
        self.assert_fails(refused)
        self.assertIn('outside', self.combined(refused).lower())
        self.assertFalse(sibling_dsh.exists())
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse(os.path.lexists(self.target))
        # An explicit --platform-dir is an intentional target and wins without
        # honoring the ambient DSH_HOME.
        reset_root = self.tmp / 'reset-root'
        self.assert_ok(self.install(
            '--platform', 'dsh', '--dev', '--platform-dir', str(reset_root), env=env))
        self.assertTrue((reset_root / SKILL_NAME).is_symlink())
        self.assertFalse(sibling_dsh.exists())
        self.assert_ok(self.uninstall(
            '--platform', 'dsh', '--platform-dir', str(reset_root), env=env))
        self.assertFalse(os.path.lexists(reset_root / SKILL_NAME))
        # A bare opt-out value is not an opt-in.
        declined = self.install(
            '--platform', 'dsh', '--dev',
            env=self.env(DSH_HOME=str(sibling_dsh), RTC_ALLOW_EXTERNAL_DSH_HOME='0'))
        self.assert_fails(declined)
        self.assertFalse(sibling_dsh.exists())
        # Explicit opt-in may deliberately use an external DSH_HOME.
        opt_in_env = self.env(DSH_HOME=str(sibling_dsh), RTC_ALLOW_EXTERNAL_DSH_HOME='1')
        self.assert_ok(self.install('--platform', 'dsh', '--dev', env=opt_in_env))
        self.assertTrue((sibling_dsh / 'skills' / SKILL_NAME).is_symlink())
        self.assertEqual(self.manifest()['platform_root'], str(sibling_dsh / 'skills'))
        self.assert_ok(self.uninstall('--platform', 'dsh', env=opt_in_env))
        self.assertFalse(os.path.lexists(sibling_dsh / 'skills' / SKILL_NAME))
        # An explicit --home that contains DSH_HOME is a matching explicit
        # selection; the ambient value is then honored inside that HOME.
        matching_parent = self.tmp / 'explicit-parent-home'
        matching_parent.mkdir()
        nested_dsh = matching_parent / 'custom-dsh-home'
        other_selected_home = self.tmp / 'other-selected-home'
        other_selected_home.mkdir()
        nested_env = self.env(HOME=str(other_selected_home), DSH_HOME=str(nested_dsh))
        self.assert_ok(self.install(
            '--platform', 'dsh', '--dev', '--home', str(matching_parent), env=nested_env))
        self.assertTrue((nested_dsh / 'skills' / SKILL_NAME).is_symlink())
        self.assertTrue((matching_parent / STATE_NAME / 'install.json').is_file())
        self.assert_ok(self.uninstall(
            '--platform', 'dsh', '--home', str(matching_parent), env=nested_env))
        self.assertFalse(os.path.lexists(nested_dsh / 'skills' / SKILL_NAME))
        # The account's real ~/.dsh inherited from an ambient environment must
        # never redirect a temp HOME; explicit --platform-dir still wins.
        real_default = None
        if pwd is not None:
            try:
                real_default = Path(pwd.getpwuid(os.getuid()).pw_dir) / '.dsh'
            except (KeyError, OSError):
                real_default = None
        other_home = self.tmp / 'ambient-dsh-home-must-not-be-used'
        explicit_root = self.tmp / 'explicit-platform-root'
        if real_default is not None:
            env = self.env(DSH_HOME=str(real_default))
            refused = self.install('--platform', 'dsh', '--dev', env=env)
            self.assert_fails(refused)
            self.assertIn('outside', self.combined(refused).lower())
            self.assertFalse(self.manifest_path.exists())
            self.assert_ok(self.install(
                '--platform', 'dsh', '--dev', '--platform-dir', str(explicit_root), env=env))
            self.assertTrue((explicit_root / SKILL_NAME).is_symlink())
            self.assert_ok(self.uninstall(
                '--platform', 'dsh', '--platform-dir', str(explicit_root), env=env))
        self.assertFalse(other_home.exists())
        # Explicit --home sandbox ignores an ambient DSH_HOME entirely.
        sandbox_home = self.tmp / 'sandbox-home'
        sandbox_home.mkdir()
        ambient = str(real_default) if real_default is not None else str(other_home)
        env = self.env(HOME=str(self.tmp / 'ignored-env-home'), DSH_HOME=ambient)
        self.assert_ok(self.install('--platform', 'dsh', '--dev', '--home', str(sandbox_home), env=env))
        self.assertTrue((sandbox_home / '.dsh/skills' / SKILL_NAME).is_symlink())
        self.assertFalse(other_home.exists())

    def test_requirements_match_runtime_package_versions(self):
        if str(REPO) not in sys.path:
            sys.path.insert(0, str(REPO))
        from tools import install_skill
        pins = install_skill.parse_requirements((REPO / 'requirements.txt').read_text(encoding='utf-8'))
        self.assertEqual(pins, [('jsonschema', '4.26.0'), ('PyYAML', '6.0.5')])
        self.assertEqual(install_skill.TOOL_VERSION, '0.4.0')
        self.assertEqual(set(install_skill._SUPPORTED_SOURCE_VERSIONS),
                         {'0.2.0', '0.4.0-rc.1', '0.4.0'})
        self.assertEqual(install_skill.MANIFEST_SCHEMA_VERSION, 1)


if __name__ == '__main__':
    unittest.main()

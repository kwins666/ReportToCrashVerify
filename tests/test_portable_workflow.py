"""Contract checks for the Linux-only portable release workflow."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml

from tools import fetch_portable_inputs


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release-build.yml"
EXPECTED_ACTIONS = {
    "actions/checkout": "d23441a48e516b6c34aea4fa41551a30e30af803",
    "actions/setup-python": "ece7cb06caefa5fff74198d8649806c4678c61a1",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "actions/attest": "1e69f48acb82d1966a394da916b4c1698aa569d6",
}


class PortableReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.workflow = yaml.safe_load(self.text)

    def test_probe_matches_source_version(self):
        from tools import portable_p0_native_probe as probe
        source = (probe.SKILL_SOURCE / 'scripts/run_store.py').read_text()
        version = re.search(r'''^RTC_VERSION = ['"]([^'"]+)''', source, re.M)[1]
        self.assertEqual(probe.MARKER, f'证据裁决库 v{version}')

    def test_finalize_checks_exact_five_release_assets(self):
        steps = self.workflow['jobs']['finalize']['steps']
        script = next(s['run'] for s in steps if 'sha256sum -c' in s.get('run', ''))
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / 'dist'
            dist.mkdir()
            archives = []
            for target in ('linux-arm64', 'linux-x64'):
                path = dist / f'rtc-0.5.0-rc.1-{target}.tar.gz'
                path.write_bytes(f'archive-{target}'.encode())
                archives.append(path)
            kit = dist / 'rtc-0.5.0-rc.1-source-kit.tar.gz'
            kit.write_bytes(b'kit bytes')
            kit_digest = hashlib.sha256(kit.read_bytes()).hexdigest()
            (dist / (kit.name + '.sha256')).write_text(f'{kit_digest}  {kit.name}\n')
            subprocess.run(['git', 'init', '-q'], cwd=tmp, check=True)
            result = subprocess.run(['bash', '-c', 'python3() { echo "$@"; };\n' + script],
                                    cwd=tmp, env={**os.environ, 'RTC_VERSION': '0.5.0-rc.1',
                                                  'GITHUB_SHA': 'c' * 40},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for target in ('linux-arm64', 'linux-x64'):
                self.assertIn(f'--target {target} --version 0.5.0-rc.1', result.stdout)
            self.assertIn('tools/source_kit.py check', result.stdout)
            self.assertIn(f'--sha256 {kit_digest}', result.stdout)
            self.assertIn(f'--source-commit {"c" * 40}', result.stdout)
            expected = ''.join(
                f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n'
                for path in sorted(archives, key=lambda p: p.name)
            )
            self.assertEqual((dist / 'SHA256SUMS').read_text(), expected)
            self.assertEqual(len(list(dist.iterdir())), 5)

    def test_finalize_refuses_missing_source_backup_asset(self):
        steps = self.workflow['jobs']['finalize']['steps']
        script = next(s['run'] for s in steps if 'sha256sum -c' in s.get('run', ''))
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / 'dist'
            dist.mkdir()
            for target in ('linux-arm64', 'linux-x64'):
                (dist / f'rtc-0.5.0-rc.1-{target}.tar.gz').write_bytes(b'archive')
            subprocess.run(['git', 'init', '-q'], cwd=tmp, check=True)
            result = subprocess.run(['bash', '-c', 'python3() { echo "$@"; };\n' + script],
                                    cwd=tmp, env={**os.environ, 'RTC_VERSION': '0.5.0-rc.1',
                                                  'GITHUB_SHA': 'c' * 40},
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)

    def test_source_kit_job_builds_and_uploads_backup(self):
        job = self.workflow['jobs']['source-kit']
        self.assertEqual(job['needs'], 'build')
        self.assertEqual(job['runs-on'], 'ubuntu-24.04')
        self.assertEqual(job['permissions'], {'contents': 'read'})
        commands = [step.get('run', '') for step in job['steps']]
        fetch = next(i for i, command in enumerate(commands)
                     if 'tools/fetch_portable_inputs.py --sources-dest source-build-inputs' in command)
        build = next(i for i, command in enumerate(commands)
                     if 'tools/source_kit.py build' in command)
        check = next(i for i, command in enumerate(commands)
                     if 'tools/source_kit.py check' in command)
        self.assertLess(fetch, build)
        self.assertEqual(build, check)
        self.assertLess(commands[build].index('tools/source_kit.py build'),
                        commands[build].index('tools/source_kit.py check'))
        self.assertIn('--version "$RTC_VERSION"', commands[build])
        self.assertIn('--source-commit "$GITHUB_SHA"', commands[build])
        self.assertIn('--sha256', commands[check])
        upload = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/upload-artifact@'))
        self.assertEqual(upload['with']['name'], 'rtc-source-kit')
        self.assertIn('rtc-*-source-kit.tar.gz', upload['with']['path'])
        self.assertIn('rtc-*-source-kit.tar.gz.sha256', upload['with']['path'])
        self.assertEqual(self.workflow['jobs']['finalize']['needs'], ['build', 'source-kit'])

    def test_finalize_downloads_all_release_artifacts(self):
        steps = self.workflow['jobs']['finalize']['steps']
        download = next(step for step in steps
                        if step.get('uses', '').startswith('actions/download-artifact@'))
        self.assertEqual(download['with']['pattern'], 'rtc-*')
        self.assertTrue(download['with']['merge-multiple'])
        verify = next(step for step in steps if 'gh attestation verify' in step.get('run', ''))
        for token in ('dist/rtc-${RTC_VERSION}-linux-arm64.tar.gz',
                      'dist/rtc-${RTC_VERSION}-linux-x64.tar.gz',
                      'rtc-${RTC_VERSION}-source-kit.tar.gz',
                      '"${KIT}.sha256"', 'dist/SHA256SUMS'):
            self.assertIn(token, verify['run'])

    def test_scripts_using_rtc_version_define_its_environment(self):
        for job_name in ('source-kit', 'finalize'):
            job = self.workflow['jobs'][job_name]
            for step in job['steps']:
                if 'RTC_VERSION' in step.get('run', ''):
                    with self.subTest(job=job_name, step=step['name']):
                        self.assertEqual(step.get('env', {}).get('RTC_VERSION'),
                                         '${{ needs.build.outputs.version }}')

    def test_native_smoke_gates_archive_upload(self):
        steps = self.workflow['jobs']['build']['steps']
        commands = [step.get('run', '') for step in steps]
        self.assertTrue(any('portable_smoke.py' in cmd for cmd in commands))
        index = next(i for i, cmd in enumerate(commands) if 'portable_smoke.py' in cmd)
        self.assertIn('check_portable_archive.py', ''.join(commands[:index + 1]))
        self.assertTrue(steps[index + 1]['uses'].startswith('actions/upload-artifact@'))

    def test_contract_gate_precedes_fetch_and_rejects_requirement_drift(self):
        steps = self.workflow['jobs']['build']['steps']
        fetch = next(i for i, s in enumerate(steps) if 'tools/fetch_portable_inputs.py' in s.get('run', ''))
        command = 'python3 -B tools/check_portable_inputs.py --contract-only'
        gates = [s for s in steps[:fetch] if s.get('run', '').strip() == command]
        self.assertEqual(len(gates), 1)
        self.assertNotIn('if', gates[0])
        self.assertFalse(gates[0].get('continue-on-error'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / 'packaging', root / 'packaging')
            (root / 'requirements.txt').write_text('PyYAML==0.0.1\n')
            run = subprocess.run([sys.executable, *command.split()[1:], '--root', tmp],
                                 cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn('requirements.txt', run.stdout)

    def test_supported_linux_targets_only_and_no_macos_or_windows(self):
        matrix = self.workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
        self.assertEqual(
            [(item["target"], item["os"], item["triple"]) for item in matrix],
            [
                ("linux-arm64", "ubuntu-24.04-arm", "aarch64-unknown-linux-gnu"),
                ("linux-x64", "ubuntu-24.04", "x86_64-unknown-linux-gnu"),
            ],
        )
        for absent in ("macos-", "darwin-", "windows-", "win64", "musl"):
            self.assertNotIn(absent, self.text)

    def test_actions_are_pinned_and_permissions_are_minimal(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(self.workflow["jobs"]["build"]["permissions"], {"contents": "read"})
        self.assertEqual(
            self.workflow["jobs"]["finalize"]["permissions"],
            {"contents": "read", "id-token": "write", "attestations": "write"},
        )
        uses = re.findall(r"uses:\s*(\S+)@([0-9a-f]+)", self.text)
        self.assertTrue(uses)
        for action, sha in uses:
            self.assertEqual(len(sha), 40, action)
            self.assertEqual(sha, EXPECTED_ACTIONS[action], action)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("contents: write", self.text)

    def test_build_is_clean_pinned_and_independently_checked(self):
        for token in (
            "test -z \"$(git status --porcelain)\"",
            "tools/fetch_portable_inputs.py",
            "--source-commit \"$GITHUB_SHA\"",
            "--source-clean",
            "--version \"$RTC_VERSION\"",
            "tools/check_portable_archive.py",
            "sha256sum -c SHA256SUMS",
            "subject-path: dist/*",
            "--signer-workflow \"$GITHUB_REPOSITORY/.github/workflows/release-build.yml\"",
            "--source-digest \"$GITHUB_SHA\"",
            "--predicate-type https://slsa.dev/provenance/v1",
            "--deny-self-hosted-runners",
        ):
            self.assertIn(token, self.text, token)

    def test_workflow_never_publishes_a_tag_or_release(self):
        for forbidden in ("gh release create", "gh release upload", "git tag", "git push", "make_latest"):
            self.assertNotIn(forbidden, self.text)
        triggers = self.workflow.get("on", self.workflow.get(True))
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(
            triggers["push"]["tags"], ["v0.5.0-rc.*", "v0.5.0"]
        )

    def test_fetch_helper_rejects_non_allowlisted_url(self):
        with self.assertRaises(ValueError):
            fetch_portable_inputs.fetch(
                "https://example.invalid/asset", Path("/tmp/never-written-rtc"),
                1, "0" * 64,
            )
        self.assertTrue(fetch_portable_inputs.RUNTIME_PREFIX.startswith("https://github.com/"))
        self.assertTrue(fetch_portable_inputs.WHEEL_PREFIX.startswith("https://files.pythonhosted.org/"))

    def test_fetch_sources_uses_exact_pinned_origins(self):
        from tools import source_kit
        self.assertEqual(fetch_portable_inputs.SOURCE_ORIGINS,
                         frozenset(pin['origin'] for pin in source_kit.SOURCE_PINS))
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(fetch_portable_inputs, 'fetch') as fetch:
                names = fetch_portable_inputs.fetch_sources(Path(tmp))
            self.assertEqual(names, [pin['name'] for pin in source_kit.SOURCE_PINS])
            self.assertEqual(fetch.call_count, len(source_kit.SOURCE_PINS))
            for call, pin in zip(fetch.call_args_list, source_kit.SOURCE_PINS):
                self.assertEqual(call.args[0], pin['origin'])
                self.assertEqual(call.args[2], pin['size'])
                self.assertEqual(call.args[3], pin['sha256'])

    def test_certifi_tag_archive_is_pinned_to_official_url(self):
        from tools import source_kit
        pin = next(item for item in source_kit.SOURCE_PINS
                   if item['name'] == 'certifi-2026.10.23-source.tar.gz')
        self.assertEqual(pin['size'], 136235)
        self.assertEqual(pin['sha256'], '2780dc8e8ee06a835e0f0285d9e234edc56dbabdfbc0ec2195b9ee93dc0f8ff8')
        self.assertEqual(pin['origin'],
                         'https://github.com/certifi/python-certifi/archive/refs/tags/2026.10.23.tar.gz')


if __name__ == "__main__":
    unittest.main()

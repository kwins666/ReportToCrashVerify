"""Contract checks for the Linux-only portable release workflow."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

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

    def test_finalize_checks_exact_linux_pair(self):
        steps = self.workflow['jobs']['finalize']['steps']
        script = next(s['run'] for s in steps if 'sha256sum -c' in s.get('run', ''))
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / 'dist'
            dist.mkdir()
            for target in ('linux-arm64', 'linux-x64'):
                (dist / f'rtc-0.5.0-rc.1-{target}.tar.gz').touch()
            subprocess.run(['git', 'init', '-q'], cwd=tmp, check=True)
            result = subprocess.run(['bash', '-c', 'python3() { echo "$@"; };\n' + script],
                                    cwd=tmp, env={**os.environ, 'RTC_VERSION': '0.5.0-rc.1'}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for target in ('linux-arm64', 'linux-x64'):
                self.assertIn(f'--target {target} --version 0.5.0-rc.1', result.stdout)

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


if __name__ == "__main__":
    unittest.main()

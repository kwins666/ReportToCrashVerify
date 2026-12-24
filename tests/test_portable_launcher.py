"""Launcher/package marker tests using a synthetic dev-interpreter wrapper."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest

from portable_test_support import build_kwargs, host_target, make_fixture
from tools.build_portable import build_portable


def _execute(stage: Path, cwd: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {
        "HOME": str(cwd),
        "PATH": "/nonexistent",
        "PYTHONHOME": "/invalid",
        "PYTHONPATH": "/invalid",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        [str(stage / "bin/rtc"), *args],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False,
    )


def _prepare(root: Path) -> Path:
    fixture = make_fixture(root)
    result = build_portable(**build_kwargs(fixture, root / "out", keep_stage=True))
    stage = Path(result["stage"])
    marker_path = stage / "portable.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["target"] = host_target()
    marker_path.write_text(json.dumps(marker), encoding="utf-8")
    return stage


def _restore_writable(root: Path) -> None:
    for base, dirs, files in os.walk(root, followlinks=False):
        os.chmod(base, stat.S_IMODE(os.stat(base).st_mode) | 0o200)
        for name in files:
            path = Path(base) / name
            if not path.is_symlink():
                os.chmod(path, stat.S_IMODE(path.lstat().st_mode) | 0o200)


class PortableLauncherTests(unittest.TestCase):
    def test_launcher_isolated_invalid_arguments_and_core_flow(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = _prepare(root)
            outside = root / "outside 空格 中文"
            project = root / "project 空格"
            output = root / "output 空格"
            for directory in (outside, project, output):
                directory.mkdir()
            bad = _execute(stage, outside, ["--invalid-portable-probe"])
            self.assertEqual(bad.returncode, 2, bad.stderr)
            self.assertEqual(bad.stderr, "")
            self.assertFalse(json.loads(bad.stdout)["success"])
            self.assertEqual(list(outside.iterdir()), [])
            base = ["--project", str(project), "--output", str(output)]
            init = _execute(stage, outside, ["init", *base])
            self.assertEqual(init.returncode, 0, init.stderr)
            run_id = json.loads(init.stdout)["run_id"]
            self.assertRegex(run_id, r"^\d{8}-\d{6}$")
            report = _execute(stage, outside, [
                "report", *base, "--run", run_id, "--locale", "zh-CN",
            ])
            self.assertEqual(report.returncode, 0, report.stderr)
            data = json.loads(report.stdout)["data"]
            self.assertEqual(data["localized_artifacts"], ["reports/summary.zh-CN.html"])
            html = output / "runs" / run_id / "reports/summary.zh-CN.html"
            self.assertIn("证据裁决库 v", html.read_text(encoding="utf-8"))
            again = _execute(stage, outside, [
                "report", *base, "--run", run_id, "--locale", "zh-CN",
            ])
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertFalse(json.loads(again.stdout)["data"]["changed"])
            validate = _execute(stage, outside, ["validate", *base, "--run", run_id])
            self.assertEqual(validate.returncode, 0, validate.stderr)
            self.assertTrue(json.loads(validate.stdout)["data"]["valid"])
            self.assertEqual(list(outside.iterdir()), [])

    def test_manifest_mismatch_corruption_and_missing_files_fail_closed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = _prepare(root)
            outside = root / "outside"
            outside.mkdir()
            marker_path = stage / "portable.json"
            original = marker_path.read_text(encoding="utf-8")
            marker = json.loads(original)
            marker["target"] = "unsupported-target"
            marker_path.write_text(json.dumps(marker), encoding="utf-8")
            result = _execute(stage, outside, ["--invalid-portable-probe"])
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("invalid or incompatible bundled package manifest", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            marker_path.write_text("{not json", encoding="utf-8")
            result = _execute(stage, outside, ["--invalid-portable-probe"])
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            marker_path.write_text(original, encoding="utf-8")
            (stage / "VERSION").write_text("9.9.9\n", encoding="utf-8")
            result = _execute(stage, outside, ["--invalid-portable-probe"])
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = _prepare(root)
            outside = root / "outside"
            outside.mkdir()
            (stage / "bin/alias").symlink_to("rtc")
            result = subprocess.run(
                [str(stage / "bin/alias"), "--invalid-portable-probe"],
                cwd=outside, env={"PATH": "/nonexistent", "HOME": str(outside)},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("must not be a symbolic link", result.stderr)
            (stage / "bin/alias").unlink()
            (stage / "runtime/python/bin/python3.14").rename(stage / "runtime/python/bin/moved")
            result = _execute(stage, outside, ["--invalid-portable-probe"])
            self.assertEqual(result.returncode, 1)
            self.assertIn("bundled Python runtime is missing", result.stderr)

    def test_launcher_does_not_write_when_program_tree_and_cwd_are_read_only(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = _prepare(root)
            outside = root / "outside readonly"
            outside.mkdir()
            paths = [stage] + [p for p in stage.rglob("*") if p.is_symlink() or p.is_file() or p.is_dir()]
            try:
                for path in sorted([p for p in paths if not p.is_symlink() and p.is_file()], key=lambda p: len(p.parts), reverse=True):
                    os.chmod(path, stat.S_IMODE(path.lstat().st_mode) & ~0o222)
                for path in sorted([p for p in paths if p.is_dir() and not p.is_symlink()], key=lambda p: len(p.parts), reverse=True):
                    os.chmod(path, stat.S_IMODE(path.stat().st_mode) & ~0o222)
                os.chmod(outside, 0o555)
                result = _execute(stage, outside, ["--invalid-portable-probe"])
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertEqual(list(outside.iterdir()), [])
            finally:
                os.chmod(outside, 0o755)
                _restore_writable(stage)


if __name__ == "__main__":
    unittest.main()

"""Focused checks for the opt-in native Linux x64 P0 evidence probe."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest import mock

from tools import portable_p0_native_probe as probe


ROOT = Path(__file__).resolve().parents[1]


class NativeProbePlanTests(unittest.TestCase):
    def test_linux_x64_plan_uses_pinned_runtime_wheels_and_lock(self):
        self.assertEqual(probe.ALLOWED_TARGETS, ("linux-x64",))
        plan = probe.load_target_plan("linux-x64")
        triple = "x86_64-unknown-linux-gnu"
        self.assertEqual(plan["target"]["triple"], triple)
        self.assertEqual(
            plan["target"]["runtime"]["asset"],
            f"cpython-3.14.11+20261215-{triple}-install_only.tar.gz")
        self.assertTrue(plan["lock"].is_file())
        self.assertEqual(len(plan["wheels"]), 6)
        self.assertTrue(all(w["sha256"] for w in plan["wheels"]))

    def test_check_only_does_not_require_matching_host_or_network(self):
        for target_id in probe.ALLOWED_TARGETS:
            with self.subTest(target=target_id):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = probe.main(["--target", target_id, "--check-only"])
                self.assertEqual(code, 0)
                summary = json.loads(out.getvalue())
                self.assertEqual(summary["target"], target_id)
                self.assertEqual(summary["wheel_count"], 6)
                self.assertIn("runtime_sha256", summary)

    def test_unknown_target_is_rejected_without_downloads(self):
        with self.assertRaises(probe.ProbeError):
            probe.load_target_plan("not-a-target")
        for dropped in ("darwin-arm64", "darwin-x64", "linux-arm64"):
            with self.subTest(target=dropped):
                with self.assertRaises(probe.ProbeError):
                    probe.load_target_plan(dropped)

    def test_host_must_match_target_without_falling_back_to_emulation(self):
        linux = probe.load_target_plan("linux-x64")["target"]
        with mock.patch("tools.portable_p0_native_probe.platform.system", return_value="Darwin"), \
                mock.patch("tools.portable_p0_native_probe.platform.machine", return_value="x86_64"):
            with self.assertRaises(probe.ProbeError):
                probe.require_native_host(linux)
        with mock.patch("tools.portable_p0_native_probe.platform.system", return_value="Linux"), \
                mock.patch("tools.portable_p0_native_probe.platform.machine", return_value="x86_64"):
            probe.require_native_host(linux)

    def test_workflow_is_read_only_and_limited_to_x64_native_runners(self):
        text = (ROOT / ".github/workflows/portable-p0-native-probe.yml").read_text("utf-8")
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("target: linux-x64\n            os: ubuntu-24.04", text)
        self.assertNotIn("darwin", text.lower())
        self.assertNotIn("macos", text.lower())
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", text)
        self.assertIn("if: always()", text)
        self.assertIn("rtc-p0-native-probe/*-evidence.json", text)
        self.assertNotIn("id-token: write", text)
        self.assertNotIn("attestations: write", text)
        self.assertNotIn("secrets.", text)


if __name__ == "__main__":
    unittest.main()

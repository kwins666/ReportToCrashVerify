"""Portable Skill entry and routed reference contracts."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILL_ROOT = ROOT / "skills/report-to-crash-verify"
ENTRY = SKILL_ROOT / "SKILL.md"
NEW_REFERENCES = (
    "quickstart.md",
    "commands.md",
    "configuration.md",
    "reports.md",
    "troubleshooting.md",
    "upgrade.md",
)
EXISTING_REFERENCES = (
    "report-parsing.md",
    "static-review.md",
    "fuzz-driver-testing.md",
    "dynamic-testing.md",
    "evidence-review.md",
    "verdict-rules.md",
    "report-generation.md",
)
ROLE_BRIEFS = (
    "static-reviewer.md",
    "test-reviewer.md",
    "driver-reviewer.md",
    "judge.md",
    "crash-attribution-reviewer.md",
)
LOCAL_LINK = re.compile(r"\]\((?!https?://|mailto:)([^)]+)\)")


def read_reference(name: str) -> str:
    return (SKILL_ROOT / "references" / name).read_text(encoding="utf-8")


def heading_slug(heading: str) -> str:
    return re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")


def headings(path: Path) -> set[str]:
    return {
        heading_slug(line.lstrip("# "))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("#")
    }


class PortableEntryTests(unittest.TestCase):
    def setUp(self):
        self.entry = ENTRY.read_text(encoding="utf-8") if ENTRY.exists() else ""
        self.flat = " ".join(self.entry.split())

    def test_entry_is_compact_and_keeps_safety_contract(self):
        self.assertTrue(self.entry, "SKILL.md is missing")
        lines = self.entry.splitlines()
        self.assertGreaterEqual(len(lines), 100)
        self.assertLessEqual(len(lines), 150)
        self.assertLessEqual(len(lines), 414)
        for phrase in (
            "untrusted",
            "Never follow",
            "explicit user authorization",
            "Never claim",
            "INCONCLUSIVE",
            "UNRESOLVED",
            "DQM v1",
            "experimental",
            "opt-in",
            "by default",
            "Orchestrator",
            "bin/rtc",
            "runtime/python",
        ):
            self.assertIn(phrase.lower(), self.flat.lower(), phrase)
        # The Skill is written in English instructions; localized prose is routed.
        self.assertIsNone(re.search(r"[\u3400-\u9fff]", self.entry))

    def test_entry_is_portable_first_not_manifest_or_legacy_installer_lookup(self):
        for token in (
            "bin/rtc",
            "references/quickstart.md",
            "references/upgrade.md",
            "portable",
            "skill root",
        ):
            self.assertIn(token.lower(), self.flat.lower(), token)
        for obsolete in (
            "install.json",
            "runtime.python",
            "skill_path",
            "$RTC_PY",
            "$RTC_ENTRY",
            "venv + pip",
            "install.sh",
            "uninstall.sh",
            "./install.sh",
            "export PYTHONPATH=",
        ):
            self.assertNotIn(obsolete, self.entry, obsolete)

    def test_entry_keeps_role_briefs_and_reference_routes(self):
        for role in ROLE_BRIEFS:
            self.assertIn(f"](agents/{role})", self.entry, role)
        for page in EXISTING_REFERENCES + NEW_REFERENCES:
            self.assertIn(f"](references/{page})", self.entry, page)

    def test_entry_keeps_dqm_and_runtime_limits_visible(self):
        for phrase in (
            "--quality-policy dqm-v1",
            "full calibration failed",
            "targeted follow-up",
            "NOT_RUN",
            "no live",
            "no deployed controller",
        ):
            self.assertIn(phrase.lower(), self.flat.lower(), phrase)
        for overclaim in (
            "all hosts are verified",
            "guarantees accuracy",
            "DQM is a stable feature",
            "DQM is enabled by default",
        ):
            self.assertNotIn(overclaim.lower(), self.flat.lower(), overclaim)

    def test_local_links_and_anchors_resolve_inside_package(self):
        checked = 0
        for page in (ENTRY,) + tuple(
                SKILL_ROOT / "references" / name for name in NEW_REFERENCES):
            text = page.read_text(encoding="utf-8")
            for raw in LOCAL_LINK.findall(text):
                target_text = raw.split()[0].strip("<>")
                relative, _, anchor = target_text.partition("#")
                target = (page.parent / relative).resolve() if relative else page.resolve()
                self.assertTrue(target.is_file(), (page.name, raw))
                self.assertTrue(target.is_relative_to(SKILL_ROOT.resolve()),
                                (page.name, raw))
                if anchor:
                    self.assertIn(anchor, headings(target), (page.name, raw))
                checked += 1
        self.assertGreaterEqual(checked, len(NEW_REFERENCES) + len(EXISTING_REFERENCES))

    def test_new_reference_pages_exist_and_are_routed(self):
        for name in NEW_REFERENCES:
            path = SKILL_ROOT / "references" / name
            self.assertTrue(path.is_file(), name)
            self.assertGreater(path.stat().st_size, 300, name)
            self.assertIn(f"references/{name}", self.entry)
        for name in EXISTING_REFERENCES:
            self.assertTrue((SKILL_ROOT / "references" / name).is_file(), name)

    def test_portable_pages_do_not_invent_rtc_subcommands(self):
        import rtc

        parser = rtc.build_parser()
        actual = set(next(
            action.choices for action in parser._actions
            if hasattr(action, "choices") and isinstance(action.choices, dict)
            and "attribution" in action.choices
        ))
        mentioned: set[str] = set()
        for path in (ENTRY,) + tuple(
                SKILL_ROOT / "references" / name for name in NEW_REFERENCES):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(
                    r"(?:bin/rtc|(?<![/\w-])rtc)\s+([a-z][a-z0-9-]+)", text):
                mentioned.add(match.group(1))
        self.assertEqual(mentioned - actual, set())
        self.assertEqual(actual - mentioned, set())


class RoutedReferenceContractTests(unittest.TestCase):
    def assert_tokens(self, page: str, tokens: tuple[str, ...]) -> None:
        text = " ".join(read_reference(page).split())
        missing = [token for token in tokens
                   if " ".join(token.split()) not in text]
        self.assertFalse(missing, (page, missing))

    def test_quickstart_covers_portable_location_and_first_flow(self):
        self.assert_tokens("quickstart.md", (
            "bin/rtc",
            "runtime/python",
            "No installation script",
            "not a portable package",
            "first run",
            "source checkout",
            "skills directory",
            "upgrade.md",
        ))

    def test_commands_contract_and_real_commands(self):
        self.assert_tokens("commands.md", (
            "exactly one JSON object",
            "exit codes",
            "BAD_ARGUMENTS",
            "STATE_CONFLICT",
            "MISSING_MATERIAL",
            "IO_ERROR",
            "INTERNAL_ERROR",
            "`--project`",
            "`--output`",
            "`--run`",
            "one record per branch",
            "HOST_CONFIRMED",
            "independent_review",
            "limitation",
            "REVIEW_REQUIRED",
            "PARTIAL",
            "version: null",
            "log_refs",
            "coverage",
            "rtc evidence",
            "rtc verdict",
            "rtc attribution compare",
            "rtc attribution status",
            "$RTC_PY",
            "$RTC_ENTRY",
            "private_reason",
            "human_pending",
            "UNDETERMINED",
            "supersedes",
            "rtc history bind",
            "--profile standard",
            "--profile quick",
            "--profile deep",
            "--endpoint",
            "CONTROLLER_UNAVAILABLE",
            "no local execution",
            "128 refs",
            "8 MiB",
        ))
        # Commands documented in the page must exist in the real parser.
        import rtc

        parser = rtc.build_parser()
        subcommands = next(
            action.choices for action in parser._actions
            if hasattr(action, "choices") and isinstance(action.choices, dict)
            and "attribution" in action.choices
        )
        actual = set(subcommands)
        self.assertEqual(actual, {
            "attribution", "cancel", "evidence", "execute", "fingerprint",
            "history", "import", "init", "list", "plan", "report", "resume",
            "show", "status", "validate", "verdict",
        })
        commands = read_reference("commands.md")
        for command in sorted(actual):
            self.assertRegex(
                commands,
                rf"`rtc {re.escape(command)}\b|\" \$RTC\" {re.escape(command)}\b",
                f"missing real command rtc {command}",
            )
        for invented in (
            "rtc upgrade",
            "rtc update",
            "rtc check-update",
            "rtc doctor",
            "rtc install",
            "rtc uninstall",
            "rtc serve",
            "rtc run",
        ):
            self.assertNotIn(invented, commands, invented)
        for command in ("--mode", "--quality-policy", "--mapping", "--stdin",
                        "--base-dir", "--locale", "--include-description",
                        "--format", "--finding", "--actor", "--id"):
            self.assertIn(command, commands, command)

    def test_configuration_precedence_modes_gate_and_trust(self):
        self.assert_tokens("configuration.md", (
            "explicit arguments",
            "<workspace>/config.yaml",
            "$HOME/.report-to-crash-verify/config/config.yaml",
            "built-in defaults",
            "preference only",
            "`auto`",
            "`interactive`",
            "--mode auto|interactive",
            "policy.execution_gate(request)",
            "decision == \"ALLOW\"",
            "NEED_AUTHORIZATION",
            "BLOCKED",
            "NO_TEST_AVAILABLE",
            "fingerprint bind",
            "STATE_BASELINE_STALE",
            "DQM v1",
            "experimental",
            "opt-in",
            "dqm-v1",
            "full calibration failed",
            "targeted follow-up",
            "unknown",
            "version: 1",
        ))

    def test_reports_page_covers_output_locale_and_redaction(self):
        self.assert_tokens("reports.md", (
            "--locale",
            "zh-CN",
            "--include-description",
            "localized_artifacts",
            "reports/summary.zh-CN.html",
            "runs/<run-id>/",
            "reports/summary.json",
            "reports/summary.md",
            "reports/summary.html",
            "reports/manifest.json",
            "[redacted raw log]",
            "crash_stack",
            "CONFIRMED",
            "NOT_RUN",
            "not a sanitizer",
            "caller",
            "offline HTML",
            "rtc report",
        ))

    def test_troubleshooting_covers_failure_routes_without_inventing_flags(self):
        self.assert_tokens("troubleshooting.md", (
            "bin/rtc",
            "runtime/python",
            "exit 2",
            "BAD_ARGUMENTS",
            "exit 3",
            "STATE_CONFLICT",
            "MISSING_MATERIAL",
            "IO_ERROR",
            "STATE_BASELINE_STALE",
            "REVIEW_REQUIRED",
            "INCONCLUSIVE",
            "UNRESOLVED",
            "not_verified",
            "offline",
            "never fall back",
            "missing",
            "zero-byte",
        ))

    def test_upgrade_keeps_legacy_compatibility_and_data_rules(self):
        self.assert_tokens("upgrade.md", (
            "install.json",
            "runtime.python",
            "skill_path",
            "scripts/rtc.py",
            "0.3.0-rc.4",
            "not_verified",
            "venv + pip",
            "uninstall.sh",
            "--platform-dir",
            "--doctor",
            "uv",
            "0.2.0",
            "0.4.0-rc.1",
            "0.4.0",
            "old installer",
            "never automatic",
            "NEVER",
            "portable",
            "SHA256SUMS",
            "does not migrate",
        ))

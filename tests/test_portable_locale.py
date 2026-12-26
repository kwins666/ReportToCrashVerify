"""Contracts for bilingual portable docs and human-readable error guidance."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

import rtc


ROOT = Path(__file__).resolve().parents[1]
README_EN = ROOT / "README.md"
README_ZH = ROOT / "README.zh-CN.md"
USAGE_EN = ROOT / "docs/usage.md"
USAGE_ZH = ROOT / "docs/usage.zh-CN.md"
QUICKSTART = ROOT / "skills/report-to-crash-verify/references/quickstart.md"
MESSAGES = ROOT / "skills/report-to-crash-verify/references/messages.json"

LOCALES = ("en", "zh-CN")
LOCAL_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
CJK = re.compile(r"[\u3400-\u9fff]")


def load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def flat(text: str) -> str:
    return " ".join(text.split())


def heading_slug(heading: str) -> str:
    return re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")


def headings(path: Path) -> set[str]:
    return {
        heading_slug(line.lstrip("#").strip())
        for line in load_text(path).splitlines()
        if re.match(r"^#{1,6} ", line)
    }


def local_links(path: Path) -> list[str]:
    refs = []
    for raw in LOCAL_LINK.findall(load_text(path)):
        target = raw.strip("<>")
        if target.startswith(("https://", "http://", "mailto:")):
            continue
        refs.append(target)
    return refs


def assert_tokens(test: unittest.TestCase, text: str, tokens: tuple[str, ...],
                  label: str) -> None:
    compact = flat(text)
    missing = [token for token in tokens
               if " ".join(token.split()) not in compact]
    test.assertFalse(missing, f"{label}: missing {missing}")


class MessageCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(load_text(MESSAGES))

    def test_catalog_covers_every_real_error_code_and_exit(self):
        self.assertEqual(self.data["schema_version"], 1)
        self.assertTrue(self.data["machine_contract"].strip())
        self.assertEqual(set(self.data["errors"]), set(LOCALES))
        for locale in LOCALES:
            entries = self.data["errors"][locale]
            self.assertEqual(set(entries), set(rtc.ERROR_EXIT_CODES),
                             f"{locale} error code set drifted")
            for code, exit_code in rtc.ERROR_EXIT_CODES.items():
                with self.subTest(locale=locale, code=code):
                    entry = entries[code]
                    self.assertEqual(entry["exit_code"], exit_code)
                    self.assertTrue(entry["summary"].strip())
                    self.assertTrue(entry["next_step"].strip())
                    self.assertLessEqual(len(entry["summary"]), 400)
                    self.assertLessEqual(len(entry["next_step"]), 600)

    def test_explanations_are_localized_without_translating_machine_codes(self):
        english = self.data["errors"]["en"]
        chinese = self.data["errors"]["zh-CN"]
        for code in rtc.ERROR_EXIT_CODES:
            with self.subTest(code=code):
                self.assertNotIn(code, chinese[code]["summary"],
                                 "machine code belongs in the key, not prose")
                self.assertFalse(CJK.search(english[code]["summary"]))
                self.assertTrue(CJK.search(chinese[code]["summary"]))
                self.assertTrue(CJK.search(chinese[code]["next_step"]))
                self.assertFalse(CJK.search(english[code]["next_step"]))
                self.assertNotEqual(english[code]["summary"], chinese[code]["summary"])
                self.assertNotEqual(english[code]["next_step"], chinese[code]["next_step"])

    def test_unknown_fallback_is_fixed_and_localized(self):
        fallback = self.data["fallback"]
        self.assertEqual(set(fallback), set(LOCALES))
        self.assertEqual(fallback["en"]["exit_code"], None)
        self.assertEqual(fallback["zh-CN"]["exit_code"], None)
        for locale in LOCALES:
            entry = fallback[locale]
            self.assertTrue(entry["summary"].strip())
            self.assertTrue(entry["next_step"].strip())
            self.assertNotIn("UNKNOWN_ERROR", entry["summary"])
        self.assertIn("do not", fallback["en"]["next_step"].lower())
        self.assertIn("不要", fallback["zh-CN"]["next_step"])
        self.assertFalse(CJK.search(fallback["en"]["summary"]))
        self.assertTrue(CJK.search(fallback["zh-CN"]["summary"]))

    def test_onboarding_guidance_is_localized_and_adaptive(self):
        onboarding = self.data["onboarding"]
        self.assertEqual(set(onboarding), set(LOCALES))
        for locale in LOCALES:
            with self.subTest(locale=locale):
                entry = onboarding[locale]
                for field in ("language_policy", "name_only", "explicit_request"):
                    self.assertTrue(entry[field].strip(), (locale, field))
                self.assertIn("JSON", entry["language_policy"])
        self.assertIn("short", onboarding["en"]["name_only"].lower())
        self.assertIn("ask", onboarding["en"]["name_only"].lower())
        self.assertIn("without", onboarding["en"]["explicit_request"].lower())
        self.assertIn("menu", onboarding["en"]["explicit_request"].lower())
        self.assertIn("简短", onboarding["zh-CN"]["name_only"])
        self.assertIn("询问", onboarding["zh-CN"]["name_only"])
        self.assertIn("不展示", onboarding["zh-CN"]["explicit_request"])
        self.assertIn("菜单", onboarding["zh-CN"]["explicit_request"])
        self.assertTrue(CJK.search(onboarding["zh-CN"]["language_policy"]))

    def test_machine_fields_and_error_codes_are_not_translated(self):
        machine = self.data["machine_contract"]
        for token in ("success", "run_id", "data", "warnings", "errors",
                      "code", "exit code", "BAD_ARGUMENTS", "IO_ERROR"):
            self.assertIn(token, machine)
        # Every key remains the literal ASCII stable code.
        for locale in LOCALES:
            self.assertTrue(all(code in rtc.ERROR_EXIT_CODES
                                for code in self.data["errors"][locale]))


class BilingualReadmeTests(unittest.TestCase):
    def test_english_readme_first_screen_states_linux_rc_scope(self):
        text = load_text(README_EN)
        first_screen = text[:7000]
        assert_tokens(self, first_screen, (
            "0.5.0-rc.1", "not a stable release",
            "rtc-0.5.0-rc.1-linux-arm64.tar.gz",
            "rtc-0.5.0-rc.1-linux-x64.tar.gz",
            "glibc 2.28", "musl", "Alpine", "Windows", "macOS",
            "~/.dsh/skills/report-to-crash-verify", "bin/rtc",
            "runtime/python", "No installation script",
            "SHA256SUMS", "attestation",
        ), "README.md first screen")

    def test_chinese_readme_first_screen_states_linux_rc_scope(self):
        text = load_text(README_ZH)
        first_screen = text[:8000]
        assert_tokens(self, first_screen, (
            "0.5.0-rc.1", "不是稳定版",
            "rtc-0.5.0-rc.1-linux-arm64.tar.gz",
            "rtc-0.5.0-rc.1-linux-x64.tar.gz",
            "glibc 2.28", "musl", "Alpine", "Windows", "macOS",
            "~/.dsh/skills/report-to-crash-verify", "bin/rtc",
            "runtime/python", "无需安装脚本",
            "SHA256SUMS", "attestation",
        ), "README.zh-CN.md first screen")

    def test_readmes_keep_honest_scope_and_limitations(self):
        en = flat(load_text(README_EN))
        zh = flat(load_text(README_ZH))
        assert_tokens(self, en, (
            "no macOS prebuilt package", "developer source path",
            "not claimed verified", "DSH",
            "no system Python, pip, or uv",
            "THIRD_PARTY_NOTICES", "licenses/INDEX.json",
            "54", "not legal advice", "still requires maintainer and legal review",
            "DQM v1", "experimental", "opt-in", "full calibration failed",
            "targeted follow-up", "NOT_RUN",
        ), "README.md")
        assert_tokens(self, zh, (
            "不发布 macOS 预构建包", "开发者源码路径",
            "未实测", "DSH",
            "无需系统 Python、pip 或 uv",
            "THIRD_PARTY_NOTICES", "licenses/INDEX.json",
            "54", "不是法律意见", "仍需负责人和法务复核",
            "DQM v1", "实验性", "显式启用", "首轮完整校准未通过",
            "定向复测", "NOT_RUN",
        ), "README.zh-CN.md")
        for text, label in ((en, "README.md"), (zh, "README.zh-CN.md")):
            for overclaim in (
                    "all hosts are verified", "Claude Code and Codex are verified",
                    "macOS is supported", "DQM is stable", "DQM v1 is stable",
                    "Claude Code 和 Codex 已支持", "所有宿主已验证",
                    "DQM 已稳定", "macOS 正式支持"):
                self.assertNotIn(overclaim.lower(), text.lower(), (label, overclaim))

    def test_readmes_cover_language_switch_onboarding_and_license_limit(self):
        en = flat(load_text(README_EN))
        zh = flat(load_text(README_ZH))
        for token in ("README.zh-CN.md", "docs/usage.md", "English",
                      "简体中文", "short adaptive guide", "explicit request",
                      "no menu", "license"):
            self.assertIn(token.lower(), en.lower(), token)
        for token in ("README.md", "docs/usage.zh-CN.md", "English",
                      "简体中文", "简短引导", "明确请求", "不展示菜单",
                      "许可"):
            self.assertIn(token, zh, token)


class BilingualUsageTests(unittest.TestCase):
    COMMON_TOKENS = (
        "bin/rtc", "runtime/python", "glibc 2.28", "musl", "Alpine",
        "Windows", "macOS", "DSH", "Claude Code", "Codex", "SHA256SUMS",
        "attestation", "immutable release", "THIRD_PARTY_NOTICES",
        "licenses/INDEX.json", "54", "DQM v1", "NOT_RUN", "--project",
        "--output", "--run", "--mode auto", "--mode interactive",
        "--quality-policy dqm-v1", "--locale", "zh-CN", "messages.json",
        "unknown", "fallback", "short guide", "explicit request", "no menu",
        "--include-description", "fingerprint bind", "STATE_BASELINE_STALE",
        "crash_stack", "log blob", "8/8", "4/4", "SARIF", "blind",
        "manual browser", "no live", "0.3.0-rc.4", "uv", "venv + pip",
        "install.json", "uninstall.sh", "--platform-dir", "--doctor",
        "not_verified",
    )

    def test_usage_covers_commands_errors_and_all_failure_boundaries(self):
        for code in rtc.ERROR_EXIT_CODES:
            self.assertIn(code, flat(load_text(USAGE_EN)))
            self.assertIn(code, flat(load_text(USAGE_ZH)))
        assert_tokens(self, load_text(USAGE_EN), self.COMMON_TOKENS,
                      "docs/usage.md")
        zh_text = flat(load_text(USAGE_ZH))
        assert_tokens(self, zh_text, self.COMMON_TOKENS, "docs/usage.zh-CN.md")
        for token in (
                "不是稳定版", "无需安装脚本", "不发布 macOS 预构建包",
                "开发者源码路径", "未实测", "不是法律意见", "仍需负责人和法务复核",
                "简短引导", "明确请求", "不展示菜单", "未知错误", "回退",
                "实验性", "显式启用", "首轮完整校准未通过", "定向复测"):
            self.assertIn(token, zh_text, token)
        self.assertGreater(len(CJK.findall(load_text(USAGE_ZH))), 2500)
        self.assertGreater(len(CJK.findall(load_text(README_ZH))), 1200)
        self.assertNotEqual(load_text(USAGE_EN), load_text(USAGE_ZH))

    def test_local_links_and_anchors_resolve_for_all_bilingual_docs(self):
        checked = 0
        for page in (README_EN, README_ZH, USAGE_EN, USAGE_ZH, QUICKSTART):
            self.assertTrue(page.is_file(), page)
            for raw in local_links(page):
                relative, _, anchor = raw.partition("#")
                target = (page.parent / relative).resolve() if relative else page.resolve()
                self.assertTrue(target.is_file(), (page.name, raw))
                self.assertTrue(target.is_relative_to(ROOT.resolve()), (page.name, raw))
                if anchor:
                    self.assertIn(anchor, headings(target), (page.name, raw))
                checked += 1
        self.assertGreaterEqual(checked, 20)

    def test_docs_link_each_other_and_messages_without_claiming_unverified_hosts(self):
        for page in (README_EN, README_ZH, USAGE_EN, USAGE_ZH):
            linked = " ".join(local_links(page))
            self.assertIn("messages.json", linked if linked else load_text(page),
                          page.name)
        self.assertIn("../skills/report-to-crash-verify/references/messages.json",
                      load_text(USAGE_EN))
        self.assertIn("../skills/report-to-crash-verify/references/messages.json",
                      load_text(USAGE_ZH))
        self.assertIn("messages.json", local_links(QUICKSTART))
        en_usage = flat(load_text(USAGE_EN))
        zh_usage = flat(load_text(USAGE_ZH))
        self.assertIn("not claimed verified", en_usage)
        self.assertIn("未实测", zh_usage)
        self.assertIn("not a stable release", flat(load_text(README_EN)))
        self.assertIn("不是稳定版", flat(load_text(README_ZH)))


if __name__ == "__main__":
    unittest.main()

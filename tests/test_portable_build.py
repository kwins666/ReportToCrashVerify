"""Portable assembly tests: allowlisted content, deterministic archive, manifest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest

from portable_test_support import build_kwargs, make_fixture
from tools.build_portable import BuildError, build_portable


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PortableBuildTests(unittest.TestCase):
    def test_build_rejects_unreviewed_source_access_text(self):
        from unittest.mock import patch

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            draft = root / 'docs/portable-source-access-v0.5.md'
            draft.parent.mkdir()
            draft.write_text('unreviewed source list\n')
            with patch('tools.portable_licenses.ROOT', root):
                with self.assertRaisesRegex(BuildError, 'source access'):
                    build_portable(**build_kwargs(fixture, root / 'out'))
            self.assertFalse(list((root / 'out').glob('*.tar.gz')))

    def test_source_access_is_bound_to_build_and_marks_dirty_sources(self):
        from tools.check_portable_archive import check_archive

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = build_portable(**build_kwargs(make_fixture(root), root / 'out',
                                    source_commit='b' * 40, source_clean=False, keep_stage=True))
            text = (Path(result['stage']) / 'THIRD_PARTY_NOTICES').read_text()
            self.assertIn('RTC 0.5.0-rc.1 (linux-x64)', text)
            self.assertIn('https://github.com/kwins666/ReportToCrashVerify/tree/' + 'b' * 40, text)
            self.assertIn('local changes are not represented', text)
            self.assertNotIn('66591585d95dd4f6e236affe2acbbc42398ad995', text)
            self.assertIn('Review pending', text)
            self.assertIn('## Optional backup download', text)
            self.assertIn('rtc-<version>-source-kit.tar.gz', text)
            checks = text.split("<<'SHA256'\n")[1].split('\nSHA256\n')[0].splitlines()
            self.assertEqual(len(checks), 5)
            for line, name in zip(checks, ['db-6.0.19.tar.gz', 'Python-3.14.11.tar.xz',
                                           'pbs.tar.gz', 'pip-26.3.1.tar.gz', 'certifi-2026.10.23.tar.gz']):
                self.assertRegex(line, r'^[a-f0-9]{64}  ')
                self.assertEqual(line[66:], name)
            self.assertTrue(check_archive(Path(result['archive']))['success'])

    def test_stable_label_cannot_be_applied_to_candidate_code(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            with self.assertRaisesRegex(BuildError, 'RTC_VERSION'):
                build_portable(**build_kwargs(fixture, root / 'out', version='0.5.0'))
            self.assertFalse(list((root / 'out').glob('*.tar.gz')))

    def test_build_is_deterministic_and_excludes_non_portable_sources(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root, add_cache=True)
            first = build_portable(**build_kwargs(fixture, root / "out1", keep_stage=True))
            second = build_portable(**build_kwargs(fixture, root / "out2"))
            self.assertTrue(first["success"])
            self.assertEqual(first["sha256"], second["sha256"])
            self.assertEqual(first["size"], second["size"])
            self.assertEqual(first["license_entries"], 54)
            archive = Path(first["archive"])
            self.assertTrue(archive.is_file())
            sidecar = Path(first["sidecar"]).read_text(encoding="utf-8")
            self.assertEqual(sidecar, f"{first['sha256']}  {archive.name}\n")
            with tarfile.open(archive, "r:gz") as tar:
                names = tar.getnames()
            self.assertTrue(all(n == "report-to-crash-verify" or n.startswith("report-to-crash-verify/") for n in names))
            self.assertEqual({n.split("/")[0] for n in names}, {"report-to-crash-verify"})
            self.assertFalse(any("execution_jobs.py" in n for n in names))
            self.assertFalse(any("/tools/" in n or n.endswith("/tools") for n in names))
            self.assertFalse(any("__pycache__" in n or n.endswith(".pyc") for n in names))
            for required in (
                "report-to-crash-verify/SKILL.md",
                "report-to-crash-verify/VERSION",
                "report-to-crash-verify/portable.json",
                "report-to-crash-verify/bin/rtc",
                "report-to-crash-verify/THIRD_PARTY_NOTICES",
                "report-to-crash-verify/licenses/INDEX.json",
                "report-to-crash-verify/runtime/python/bin/python3.14",
                "report-to-crash-verify/scripts/rtc.py",
            ):
                self.assertIn(required, names)
            stage = Path(first["stage"])
            self.assertTrue((stage / "bin/rtc").stat().st_mode & 0o111)
            marker = json.loads((stage / "portable.json").read_text(encoding="utf-8"))
            self.assertEqual(marker["schema_version"], 1)
            self.assertEqual(marker["target"], "linux-x64")
            self.assertEqual(marker["version"], "0.5.0-rc.1")
            self.assertEqual(marker["source_commit"], "a" * 40)
            self.assertTrue(marker["source_clean"])
            self.assertEqual(marker["license_index"]["files"], 54)
            self.assertEqual(marker["license_index"]["bytes"], first["license_bytes"])
            actual_paths = {
                path.relative_to(stage).as_posix()
                for path in stage.rglob("*")
                if path.is_file() or path.is_symlink()
            } - {"portable.json"}
            self.assertEqual({m["path"] for m in marker["members"]}, actual_paths)
            self.assertNotIn("portable.json", [m["path"] for m in marker["members"]])
            self.assertFalse((root / "out2/.stage").exists())

    def test_existing_output_is_not_overwritten(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            out = root / "out"
            result = build_portable(**build_kwargs(fixture, out))
            original = Path(result["archive"]).read_bytes()
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, out))
            self.assertEqual(Path(result["archive"]).read_bytes(), original)

    def test_tampered_runtime_or_wheel_fails_and_cleans_partial_archive(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            wheel = fixture["wheels_dir"] / fixture["target"]["wheels"][0]["filename"]
            wheel.write_bytes(wheel.read_bytes() + b"tamper")
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out"))
            self.assertFalse(list((root / "out").glob("rtc-*")))
            self.assertFalse((root / "out/.stage").exists())
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            fixture["runtime_archive"].write_bytes(fixture["runtime_archive"].read_bytes() + b"tamper")
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out"))

    def test_unknown_source_entry_and_bad_identity_are_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            (fixture["source_root"] / "skills/report-to-crash-verify/EXTRA").write_text("no")
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out"))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out", source_commit="HEAD"))
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out", version="../../evil"))
            with self.assertRaises(BuildError):
                build_portable(**build_kwargs(fixture, root / "out", target_id="darwin-arm64"))

    def test_manifest_members_match_archive_payload_hashes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = make_fixture(root)
            result = build_portable(**build_kwargs(fixture, root / "out", keep_stage=True))
            stage = Path(result["stage"])
            marker = json.loads((stage / "portable.json").read_text(encoding="utf-8"))
            for item in marker["members"]:
                path = stage / item["path"]
                if item["type"] == "file":
                    self.assertEqual(_sha(path.read_bytes()), item["sha256"], item["path"])
                    self.assertEqual(path.stat().st_size, item["size"])
                    self.assertIn(item["mode"], {"0644", "0755"}, item["path"])
                else:
                    self.assertTrue(path.is_symlink(), item["path"])


if __name__ == "__main__":
    unittest.main()

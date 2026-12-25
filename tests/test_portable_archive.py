"""Read-only validation tests for the independent portable archive checker."""

from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from portable_test_support import build_kwargs, make_fixture
from tools.build_portable import build_portable


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/check_portable_archive.py"
TOP = "report-to-crash-verify"
TARGET = "linux-x64"
VERSION = "0.5.0-rc.1"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_tree(archive: Path) -> dict:
    tree = {
        "root_mode": None,
        "dirs": {},
        "files": {},
        "symlinks": {},
    }
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.rstrip("/") if member.isdir() else member.name
            if name == TOP:
                tree["root_mode"] = member.mode
                continue
            if not name.startswith(TOP + "/"):
                raise AssertionError(f"unexpected member in fixture: {name}")
            rel = name[len(TOP) + 1 :]
            if member.isdir():
                tree["dirs"][rel] = member.mode
            elif member.issym():
                tree["symlinks"][rel] = {"target": member.linkname, "mode": member.mode}
            elif member.isreg():
                stream = tar.extractfile(member)
                assert stream is not None
                tree["files"][rel] = {
                    "data": stream.read(),
                    "mode": member.mode,
                }
            else:
                raise AssertionError(f"unexpected member type: {name}")
    return tree


def prune_empty_dirs(tree: dict) -> None:
    paths = set(tree["files"]) | set(tree["symlinks"])
    needed = set()
    for rel in paths:
        parent = Path(rel).parent
        while str(parent) not in ("", "."):
            needed.add(parent.as_posix())
            parent = parent.parent
    tree["dirs"] = {rel: mode for rel, mode in tree["dirs"].items() if rel in needed}


def add_file(tree: dict, rel: str, data: bytes, mode: int = 0o644) -> None:
    parent = Path(rel).parent
    while str(parent) not in ("", "."):
        tree["dirs"].setdefault(parent.as_posix(), 0o755)
        parent = parent.parent
    tree["files"][rel] = {"data": data, "mode": mode}


def add_symlink(tree: dict, rel: str, target: str) -> None:
    parent = Path(rel).parent
    while str(parent) not in ("", "."):
        tree["dirs"].setdefault(parent.as_posix(), 0o755)
        parent = parent.parent
    tree["symlinks"][rel] = {"target": target, "mode": 0o755}


def sync_marker(
    tree: dict,
    *,
    update_members: bool = True,
    update_refs: bool = True,
    update_license_counts: bool = False,
) -> None:
    marker = json.loads(tree["files"]["portable.json"]["data"].decode("utf-8"))
    if update_members:
        members = []
        for rel in sorted(set(tree["files"]) | set(tree["symlinks"])):
            if rel == "portable.json":
                continue
            if rel in tree["files"]:
                item = tree["files"][rel]
                members.append(
                    {
                        "path": rel,
                        "type": "file",
                        "size": len(item["data"]),
                        "mode": f"{item['mode']:04o}",
                        "sha256": sha(item["data"]),
                    }
                )
            else:
                item = tree["symlinks"][rel]
                members.append(
                    {
                        "path": rel,
                        "type": "symlink",
                        "target": item["target"],
                    }
                )
        marker["members"] = members
    if update_refs:
        if "THIRD_PARTY_NOTICES" in tree["files"]:
            marker["third_party_notices"]["sha256"] = sha(
                tree["files"]["THIRD_PARTY_NOTICES"]["data"]
            )
        if "licenses/INDEX.json" in tree["files"]:
            marker["license_index"]["sha256"] = sha(
                tree["files"]["licenses/INDEX.json"]["data"]
            )
    if update_license_counts and "licenses/INDEX.json" in tree["files"]:
        index = json.loads(tree["files"]["licenses/INDEX.json"]["data"].decode("utf-8"))
        marker["license_index"]["files"] = index["totals"]["license_or_attribution_files"]
        marker["license_index"]["bytes"] = index["totals"]["bytes"]
    tree["files"]["portable.json"]["data"] = (
        json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def write_tree(tree: dict, destination: Path) -> None:
    duplicate = (set(tree["dirs"]) & set(tree["files"])) | (
        set(tree["dirs"]) & set(tree["symlinks"])
    ) | (set(tree["files"]) & set(tree["symlinks"]))
    if duplicate:
        raise AssertionError(f"overlapping fixture paths: {duplicate}")
    with destination.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                root = tarfile.TarInfo(TOP)
                root.type = tarfile.DIRTYPE
                root.mode = tree["root_mode"]
                root.mtime = 0
                tar.addfile(root)
                for rel in sorted(set(tree["dirs"]) | set(tree["files"]) | set(tree["symlinks"])):
                    info = tarfile.TarInfo(f"{TOP}/{rel}")
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    if rel in tree["dirs"]:
                        info.type = tarfile.DIRTYPE
                        info.mode = tree["dirs"][rel]
                        info.size = 0
                        tar.addfile(info)
                    elif rel in tree["symlinks"]:
                        item = tree["symlinks"][rel]
                        info.type = tarfile.SYMTYPE
                        info.linkname = item["target"]
                        info.mode = item["mode"]
                        info.size = 0
                        tar.addfile(info)
                    else:
                        item = tree["files"][rel]
                        info.type = tarfile.REGTYPE
                        info.mode = item["mode"]
                        info.size = len(item["data"])
                        tar.addfile(info, io.BytesIO(item["data"]))


def raw_members(archive: Path) -> list[tuple[tarfile.TarInfo, bytes]]:
    items = []
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            data = b""
            if member.isreg():
                stream = tar.extractfile(member)
                assert stream is not None
                data = stream.read()
            items.append((copy.copy(member), data))
    return items


def write_raw_members(items: list[tuple[tarfile.TarInfo, bytes]], destination: Path) -> None:
    with destination.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for info, data in items:
                    tar.addfile(info, io.BytesIO(data) if info.isreg() else None)


def custom_member(name: str, *, kind: str = "file", data: bytes = b"x", mode: int = 0o644, target: str = "") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.mtime = 0
    info.mode = mode
    if kind == "dir":
        info.type = tarfile.DIRTYPE
        info.size = 0
        return info, b""
    if kind == "symlink":
        info.type = tarfile.SYMTYPE
        info.linkname = target
        info.size = 0
        return info, b""
    info.type = tarfile.REGTYPE
    info.size = len(data)
    return info, data


class PortableArchiveCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = TemporaryDirectory(prefix="rtc-archive-tests ")
        cls.root = Path(cls._tmp.name)
        fixture = make_fixture(cls.root, add_cache=True)
        cls.base_result = build_portable(**build_kwargs(fixture, cls.root / "out"))
        cls.base_archive = Path(cls.base_result["archive"])
        cls.base_sha = cls.base_result["sha256"]
        cls.tree = read_tree(cls.base_archive)
        cls.counter = 0

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def archive_from_tree(self, tree: dict, *, sync: bool = True, sync_kwargs: dict | None = None) -> Path:
        if sync:
            sync_marker(tree, **(sync_kwargs or {}))
        self.__class__.counter += 1
        dest = self.root / f"mutated-{self.counter}.tar.gz"
        write_tree(tree, dest)
        return dest

    def mutated_tree(self) -> dict:
        return copy.deepcopy(self.tree)

    def assert_failure(self, archive: Path, code: str | None = None, **kwargs):
        from tools.check_portable_archive import check_archive

        result = check_archive(archive, **kwargs)
        self.assertFalse(result["success"], result)
        self.assertTrue(result["errors"], result)
        self.assertIn("code", result["errors"][0])
        self.assertIn("message", result["errors"][0])
        if code is not None:
            self.assertEqual(result["errors"][0]["code"], code, result)
        return result

    # --- valid path and CLI ---

    def test_valid_archive_passes_and_reports_facts(self):
        from tools.check_portable_archive import check_archive

        result = check_archive(self.base_archive)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["target"], TARGET)
        self.assertEqual(result["version"], VERSION)
        self.assertEqual(result["archive_sha256"], self.base_sha)
        self.assertEqual(result["license_entries"], 54)
        self.assertFalse(result["errors"])
        self.assertEqual(result["source_commit"], "a" * 40)
        self.assertTrue(result["source_clean"])
        self.assertGreater(result["members"], 100)

    def test_expected_target_version_and_sha256_are_checked(self):
        from tools.check_portable_archive import check_archive

        result = check_archive(
            self.base_archive,
            expected_target=TARGET,
            expected_version=VERSION,
            expected_sha256=self.base_sha,
        )
        self.assertTrue(result["success"], result)
        self.assert_failure(self.base_archive, "TARGET_MISMATCH", expected_target="linux-arm64")
        self.assert_failure(self.base_archive, "VERSION_MISMATCH", expected_version="0.4.0")
        self.assert_failure(self.base_archive, "ARCHIVE_SHA256_MISMATCH", expected_sha256="0" * 64)

    def test_sidecar_sha256_is_supported_and_checked(self):
        from tools.check_portable_archive import check_archive

        sidecar = self.root / (self.base_archive.name + ".sha256")
        sidecar.write_text(f"{self.base_sha}  {self.base_archive.name}\n", encoding="utf-8")
        self.assertTrue(check_archive(self.base_archive, expected_sha256=str(sidecar))["success"])
        sidecar.write_text(f"{'0' * 64}  {self.base_archive.name}\n", encoding="utf-8")
        self.assert_failure(self.base_archive, "ARCHIVE_SHA256_MISMATCH", expected_sha256=str(sidecar))
        sidecar.write_text(f"{self.base_sha}  wrong-name.tar.gz\n", encoding="utf-8")
        self.assert_failure(self.base_archive, expected_sha256=str(sidecar))

    def test_cli_emits_stable_json_and_exit_codes(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        command = [
            sys.executable, str(CHECKER),
            "--archive", str(self.base_archive),
            "--target", TARGET,
            "--version", VERSION,
            "--sha256", self.base_sha,
        ]
        good = subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(good.stderr, "")
        payload = json.loads(good.stdout)
        self.assertTrue(payload["success"], payload)
        self.assertEqual(payload["target"], TARGET)
        self.assertEqual(payload["version"], VERSION)
        self.assertEqual(payload["errors"], [])

        bad = subprocess.run(
            [sys.executable, str(CHECKER), "--archive", str(self.base_archive), "--target", "linux-arm64"],
            capture_output=True, text=True, env=env, timeout=60,
        )
        self.assertEqual(bad.returncode, 1, bad.stderr)
        failure = json.loads(bad.stdout)
        self.assertFalse(failure["success"])
        self.assertEqual(failure["errors"][0]["code"], "TARGET_MISMATCH")
        self.assertEqual(bad.stderr, "")

    def test_checker_does_not_extract_archive_members(self):
        from tools.check_portable_archive import check_archive

        with mock.patch.object(tarfile.TarFile, "extractall", side_effect=AssertionError("must not extract")), \
                mock.patch.object(tarfile.TarFile, "extract", side_effect=AssertionError("must not extract")):
            self.assertTrue(check_archive(self.base_archive)["success"])

    # --- path and structural hostile archives ---

    def test_extra_top_level_entry_is_rejected(self):
        tree = self.mutated_tree()
        add_file(tree, "UNEXPECTED.txt", b"extra")
        self.assert_failure(self.archive_from_tree(tree), "UNEXPECTED_TOP_LEVEL")

    def test_absolute_path_is_rejected(self):
        items = raw_members(self.base_archive)
        items.append(custom_member("/tmp/absolute-evil", data=b"evil"))
        dest = self.root / "absolute.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest, "UNSAFE_PATH")

    def test_traversal_path_is_rejected(self):
        for raw in ("../escape.txt", f"{TOP}/../escape.txt", f"{TOP}/bin/../../escape.txt"):
            with self.subTest(raw=raw):
                items = raw_members(self.base_archive)
                items.append(custom_member(raw, data=b"evil"))
                dest = self.root / f"traversal-{sha(raw.encode())[:6]}.tar.gz"
                write_raw_members(items, dest)
                self.assert_failure(dest, "UNSAFE_PATH")

    def test_backslash_and_nul_paths_are_rejected(self):
        items = raw_members(self.base_archive)
        items.append(custom_member(f"{TOP}/bin\\evil", data=b"evil"))
        dest = self.root / "backslash.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest, "UNSAFE_PATH")

        # USTAR/PAX tar names are NUL-terminated, so a NUL cannot survive as
        # part of a normal member name. It must still fail closed (never pass).
        items = raw_members(self.base_archive)
        items.append(custom_member(f"{TOP}/bin/evil\x00name", data=b"evil"))
        dest = self.root / "nul-name.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest)

    def test_duplicate_archive_member_is_rejected(self):
        items = raw_members(self.base_archive)
        duplicate = next(item for item in items if item[0].name == f"{TOP}/SKILL.md")
        items.append(copy.deepcopy(duplicate))
        dest = self.root / "duplicate.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest, "DUPLICATE_MEMBER")

    def test_symlink_inside_package_is_allowed(self):
        tree = self.mutated_tree()
        add_symlink(tree, "runtime/python/bin/python3", "python3.14")
        dest = self.archive_from_tree(tree)
        from tools.check_portable_archive import check_archive

        result = check_archive(dest)
        self.assertTrue(result["success"], result)
        self.assertGreaterEqual(result["symlinks"], 1)

    def test_escaping_or_absolute_symlink_is_rejected(self):
        for target in ("../../../../outside", "/etc/passwd", "../../../../../tmp/evil"):
            with self.subTest(target=target):
                tree = self.mutated_tree()
                add_symlink(tree, "runtime/python/bin/escape", target)
                self.assert_failure(self.archive_from_tree(tree), "UNSAFE_SYMLINK")

    def test_disallowed_special_member_type_is_rejected(self):
        items = raw_members(self.base_archive)
        link = tarfile.TarInfo(f"{TOP}/hardlink")
        link.type = tarfile.LNKTYPE
        link.linkname = f"{TOP}/SKILL.md"
        link.mode = 0o644
        items.append((link, b""))
        dest = self.root / "hardlink.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest, "UNSAFE_MEMBER_TYPE")

        items = raw_members(self.base_archive)
        dev = tarfile.TarInfo(f"{TOP}/device")
        dev.type = tarfile.CHRTYPE
        dev.devmajor = 1
        dev.devminor = 3
        dev.mode = 0o644
        items.append((dev, b""))
        dest = self.root / "device.tar.gz"
        write_raw_members(items, dest)
        self.assert_failure(dest, "UNSAFE_MEMBER_TYPE")

    def test_forbidden_skill_payload_is_rejected_even_with_updated_marker(self):
        cases = {
            "execution-jobs": ("scripts/execution_jobs.py", b"bad\n"),
            "scripts-cache": ("scripts/__pycache__/evil.pyc", b"bad\n"),
            "templates-pyc": ("templates/evil.pyc", b"bad\n"),
            "skill-tools": ("scripts/tools/evil.py", b"bad\n"),
            "skill-tests": ("scripts/tests/test_evil.py", b"bad\n"),
        }
        for label, (rel, data) in cases.items():
            with self.subTest(case=label):
                tree = self.mutated_tree()
                add_file(tree, rel, data)
                self.assert_failure(self.archive_from_tree(tree), "FORBIDDEN_CONTENT")

    def test_upstream_runtime_cache_and_vendored_tests_are_preserved(self):
        tree = self.mutated_tree()
        add_file(tree, "runtime/python/lib/python3.14/encodings/__pycache__/extra.pyc", b"cache")
        add_file(tree, "runtime/python/lib/python3.14/site-packages/pip/_vendor/certifi/tests/test_extra.py", b"# vendored test\n")
        dest = self.archive_from_tree(tree)
        from tools.check_portable_archive import check_archive

        result = check_archive(dest)
        self.assertTrue(result["success"], result)

        tree = self.mutated_tree()
        add_file(tree, "runtime/python/lib/python3.14/site-packages/execution_jobs.py", b"bad")
        self.assert_failure(self.archive_from_tree(tree), "FORBIDDEN_CONTENT")

    def test_top_level_tools_and_tests_are_rejected(self):
        for top in ("tools", "tests", "__pycache__"):
            with self.subTest(top=top):
                tree = self.mutated_tree()
                add_file(tree, f"{top}/evil.py", b"bad")
                self.assert_failure(self.archive_from_tree(tree), "FORBIDDEN_CONTENT")

    # --- manifest, digest, permissions, VERSION ---

    def test_file_changed_but_manifest_keeps_old_digest_is_rejected(self):
        tree = self.mutated_tree()
        original = tree["files"]["SKILL.md"]["data"]
        tree["files"]["SKILL.md"]["data"] = b"X" + original[1:]
        self.assert_failure(self.archive_from_tree(tree, sync=False), "HASH_MISMATCH")

    def test_version_content_mismatch_is_rejected_even_with_updated_manifest(self):
        tree = self.mutated_tree()
        tree["files"]["VERSION"]["data"] = b"9.9.9\n"
        self.assert_failure(self.archive_from_tree(tree), "VERSION_MISMATCH")

    def test_malformed_manifest_schema_is_rejected(self):
        for field, value in (
            ("schema_version", 2),
            ("product", "other-product"),
            ("target", "darwin-arm64"),
            ("version", "../../bad"),
            ("source_commit", "HEAD"),
            ("source_clean", 1),
        ):
            with self.subTest(field=field):
                tree = self.mutated_tree()
                marker = json.loads(tree["files"]["portable.json"]["data"].decode("utf-8"))
                marker[field] = value
                tree["files"]["portable.json"]["data"] = (
                    json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")
                self.assert_failure(self.archive_from_tree(tree, sync=False), "MANIFEST_INVALID")

    def test_bin_rtc_must_be_executable(self):
        tree = self.mutated_tree()
        tree["files"]["bin/rtc"]["mode"] = 0o644
        result = self.assert_failure(self.archive_from_tree(tree), "INVALID_MODE")
        self.assertIn("bin/rtc", result["errors"][0]["message"])

    def test_group_writable_file_and_directory_modes_are_rejected(self):
        tree = self.mutated_tree()
        tree["files"]["SKILL.md"]["mode"] = 0o664
        self.assert_failure(self.archive_from_tree(tree), "INVALID_MODE")
        tree = self.mutated_tree()
        tree["dirs"]["scripts"] = 0o775
        self.assert_failure(self.archive_from_tree(tree), "INVALID_MODE")

    def test_manifest_missing_member_or_extra_member_is_rejected(self):
        tree = self.mutated_tree()
        marker = json.loads(tree["files"]["portable.json"]["data"])
        marker["members"] = [
            item for item in marker["members"] if item["path"] != "NOTICE"
        ]
        tree["files"]["portable.json"]["data"] = (
            json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode()
        self.assert_failure(self.archive_from_tree(tree, sync=False), "UNEXPECTED_MEMBER")

        tree = self.mutated_tree()
        marker = json.loads(tree["files"]["portable.json"]["data"])
        marker["members"].append(
            {
                "path": "ghost.txt",
                "type": "file",
                "size": 1,
                "mode": "0644",
                "sha256": "0" * 64,
            }
        )
        tree["files"]["portable.json"]["data"] = (
            json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode()
        self.assert_failure(self.archive_from_tree(tree, sync=False), "MISSING_MEMBER")

    # --- license mirror, index and notices ---

    def test_missing_source_access_is_rejected_even_with_updated_hashes(self):
        tree = self.mutated_tree()
        notice = tree['files']['THIRD_PARTY_NOTICES']
        notice['data'] = notice['data'].split(b'\n5. Source access\n')[0]
        self.assert_failure(self.archive_from_tree(tree), 'SOURCE_ACCESS_INVALID')

    def test_rehashed_source_access_drift_is_rejected(self):
        for token in (b'RTC 0.5.0-rc.1 (linux-x64)', b'/tree/' + b'a' * 40,
                      b'ftp.osuosl.org', b'2917c28f60903908', b'certifi-2026.10.23.tar.gz',
                      b'Review pending'):
            with self.subTest(token=token):
                tree = self.mutated_tree()
                notice = tree['files']['THIRD_PARTY_NOTICES']
                self.assertIn(token, notice['data'])
                notice['data'] = notice['data'].replace(token, b'changed')
                self.assert_failure(self.archive_from_tree(tree), 'SOURCE_ACCESS_INVALID')

    def test_missing_license_mirror_file_is_rejected(self):
        tree = self.mutated_tree()
        del tree["files"]["licenses/python-build-standalone/LICENSE"]
        prune_empty_dirs(tree)
        self.assert_failure(self.archive_from_tree(tree), "MISSING_LICENSE_MIRROR")

    def test_extra_unindexed_license_file_is_rejected(self):
        tree = self.mutated_tree()
        add_file(tree, "licenses/runtime/extra-license.txt", b"not in index\n")
        self.assert_failure(self.archive_from_tree(tree), "UNINDEXED_LICENSE_FILE")

    def test_missing_license_index_entry_is_rejected(self):
        tree = self.mutated_tree()
        index = json.loads(tree["files"]["licenses/INDEX.json"]["data"].decode("utf-8"))
        removed = next(
            entry for entry in index["entries"]
            if entry["mirror_path"] == "licenses/python-build-standalone/LICENSE.component24.txt"
        )
        index["entries"] = [
            entry for entry in index["entries"]
            if entry["mirror_path"] != removed["mirror_path"]
        ]
        index["totals"]["license_or_attribution_files"] = len(index["entries"])
        index["totals"]["bytes"] = sum(entry["size"] for entry in index["entries"])
        index["totals"]["unique_content_hashes"] = len(
            {entry["sha256"] for entry in index["entries"]}
        )
        tree["files"]["licenses/INDEX.json"]["data"] = (
            json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        del tree["files"][removed["mirror_path"]]
        prune_empty_dirs(tree)
        self.assert_failure(
            self.archive_from_tree(tree, sync_kwargs={"update_license_counts": True}),
            "LICENSE_INDEX_INVALID",
        )

    def test_license_mirror_tampered_after_manifest_is_rejected(self):
        tree = self.mutated_tree()
        original = tree["files"]["licenses/runtime/cpython/LICENSE.txt"]["data"]
        tree["files"]["licenses/runtime/cpython/LICENSE.txt"]["data"] = b"Y" + original[1:]
        self.assert_failure(self.archive_from_tree(tree, sync=False), "LICENSE_HASH_MISMATCH")

    def test_license_index_totals_and_duplicate_mapping_are_checked(self):
        tree = self.mutated_tree()
        index = json.loads(tree["files"]["licenses/INDEX.json"]["data"].decode("utf-8"))
        index["totals"]["bytes"] += 1
        tree["files"]["licenses/INDEX.json"]["data"] = (
            json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        self.assert_failure(self.archive_from_tree(tree), "LICENSE_INDEX_INVALID")

        tree = self.mutated_tree()
        index = json.loads(tree["files"]["licenses/INDEX.json"]["data"].decode("utf-8"))
        index["in_place_duplicates"] = index["in_place_duplicates"][:-1]
        tree["files"]["licenses/INDEX.json"]["data"] = (
            json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        self.assert_failure(self.archive_from_tree(tree), "LICENSE_INDEX_INVALID")

    def test_notice_must_be_nonempty_and_match_marker(self):
        tree = self.mutated_tree()
        tree["files"]["THIRD_PARTY_NOTICES"]["data"] = b"   \n"
        self.assert_failure(self.archive_from_tree(tree), "NOTICE_EMPTY")

        tree = self.mutated_tree()
        tree["files"]["THIRD_PARTY_NOTICES"]["data"] += b"tamper\n"
        self.assert_failure(self.archive_from_tree(tree, sync=False), "NOTICE_HASH_MISMATCH")

    def test_runtime_in_place_license_drift_is_rejected(self):
        tree = self.mutated_tree()
        tree["files"]["runtime/python/lib/python3.14/site-packages/pip/_vendor/v00/LICENSE"]["data"] += b"tamper"
        self.assert_failure(self.archive_from_tree(tree), "LICENSE_SOURCE_MISMATCH")

    def test_corrupt_archive_fails_closed(self):
        dest = self.root / "corrupt.tar.gz"
        dest.write_bytes(self.base_archive.read_bytes()[:30] + b"not gzip")
        self.assert_failure(dest, "ARCHIVE_UNREADABLE")


if __name__ == "__main__":
    unittest.main()

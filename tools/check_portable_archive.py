#!/usr/bin/env python3
"""Independently validate a portable Skill archive without extracting it.

The checker reads gzip/tar streams and computes member digests in memory. It
never calls tar extraction and never writes to the filesystem. The builder's
``portable.json`` is one input checked against independently collected archive
facts and the license mirror's own index; it is not trusted by itself.

This is a packaging/security structure check, not code execution, malware
analysis, legal review, or a substitute for provenance/attestation verification.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import sys
import tarfile
from typing import Any
import zlib


TOP = "report-to-crash-verify"
ALLOWED_TARGETS = ("linux-arm64", "linux-x64")
TARGET_ARCH = {"linux-arm64": "arm64", "linux-x64": "x64"}
TARGET_TRIPLE = {
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "linux-x64": "x86_64-unknown-linux-gnu",
}
PINNED_PYTHON = "3.14.11"
PINNED_GLIBC = "2.28"
# Independent of the builder, source checkout and archive-supplied digests.
PINNED_SOURCE_ACCESS = "efd452ae83c04086d828740e84281f0dbfafa45636a233e9bd6f52940c343a00"
PINNED_UPSTREAM = {
    "repository": "astral-sh/python-build-standalone",
    "release_tag": "20261215",
    "commit": "e71e6429170678ded6b7c5033cb9a71254df6260",
    "repository_license": "MPL-2.0",
}
PYTHON_EXECUTABLE_ARCHIVE = "runtime/python/bin/python3.14"
ALLOWED_TOP_FILES = {
    "SKILL.md", "LICENSE", "NOTICE", "VERSION",
    "THIRD_PARTY_NOTICES", "portable.json",
}
ALLOWED_TOP_DIRS = {
    "agents", "config", "references", "schemas", "scripts", "templates",
    "runtime", "bin", "licenses",
}
REQUIRED_FILES = {
    "SKILL.md", "LICENSE", "NOTICE", "VERSION", "portable.json",
    "THIRD_PARTY_NOTICES", "licenses/INDEX.json", "bin/rtc",
    PYTHON_EXECUTABLE_ARCHIVE,
}
METADATA_LIMITS = {
    "portable.json": 8 * 1024 * 1024,
    "VERSION": 64,
    "THIRD_PARTY_NOTICES": 2 * 1024 * 1024,
    "licenses/INDEX.json": 4 * 1024 * 1024,
}
MAX_MEMBERS = 20_000
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024

_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MODE_RE = re.compile(r"^(?:0644|0755)$")
FORBIDDEN_COMPONENTS = {"tools", "tests", "__pycache__"}
FORBIDDEN_SCRIPT = "execution_jobs.py"
FORBIDDEN_SUFFIXES = (".pyc", ".pyo")
EXPECTED_LICENSE_CATEGORIES = {
    "runtime-provider-component-license": 25,
    "cpython-stdlib-license": 1,
    "pip-license-or-attribution": 22,
    "python-package-license": 6,
}
EXPECTED_LICENSE_TOTAL = 54
EXPECTED_IN_PLACE_DUPLICATES = 20
_CATEGORY_PREFIX = {
    "runtime-provider-component-license": "licenses/python-build-standalone/",
    "cpython-stdlib-license": "licenses/runtime/cpython/",
    "pip-license-or-attribution": "licenses/runtime/pip/",
    "python-package-license": "licenses/runtime/python-packages/",
}


class ArchiveError(Exception):
    """A validation failure with a stable, non-sensitive code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _fail(code: str, message: str) -> None:
    raise ArchiveError(code, message)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex(value: Any, length: int, code: str, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        _fail(code, f"{label}: expected lowercase {length}-character hex digest")
    return value


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_path(raw: Any, *, is_dir: bool, error_code: str = "UNSAFE_PATH") -> str:
    if not isinstance(raw, str) or not raw:
        _fail(error_code, "empty or non-string archive path")
    if "\x00" in raw or "\\" in raw:
        _fail(error_code, "archive path contains NUL or backslash")
    if raw.startswith("/"):
        _fail(error_code, "absolute archive path is not allowed")
    if raw.endswith("/"):
        if not is_dir:
            _fail(error_code, "regular file or symlink path has trailing slash")
        raw = raw[:-1]
    if raw in ("", "."):
        _fail(error_code, "archive path is empty or dot")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        _fail(error_code, "archive path has empty, dot, or traversal segment")
    return raw


def _validate_symlink_target(rel: str, target: Any) -> str:
    if not isinstance(target, str) or not target:
        _fail("UNSAFE_SYMLINK", f"symlink target is empty or non-string: {rel}")
    if "\x00" in target or "\\" in target:
        _fail("UNSAFE_SYMLINK", f"symlink target contains NUL or backslash: {rel}")
    if target.startswith("/"):
        _fail("UNSAFE_SYMLINK", f"symlink target is absolute: {rel}")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
        _fail("UNSAFE_SYMLINK", f"symlink target escapes package root: {rel}")
    return target


def _check_member_policy(rel: str, kind: str) -> None:
    parts = rel.split("/")
    top = parts[0]
    if rel == "runtime" or rel.startswith("runtime/"):
        if any(part == FORBIDDEN_SCRIPT for part in parts):
            _fail("FORBIDDEN_CONTENT", f"forbidden script in archive: {rel}")
    else:
        if any(part in FORBIDDEN_COMPONENTS for part in parts) or any(
                part == FORBIDDEN_SCRIPT or part.endswith(FORBIDDEN_SUFFIXES)
                for part in parts):
            _fail("FORBIDDEN_CONTENT", f"forbidden payload path: {rel}")
    if top not in ALLOWED_TOP_FILES and top not in ALLOWED_TOP_DIRS:
        _fail("UNEXPECTED_TOP_LEVEL", f"top-level entry is not allowed: {top}")
    if len(parts) == 1:
        expected_kind = "file" if top in ALLOWED_TOP_FILES else "dir"
        if kind != expected_kind:
            _fail("UNEXPECTED_TOP_LEVEL", f"wrong member type for top-level entry: {top}")
    elif top not in ALLOWED_TOP_DIRS:
        _fail("UNEXPECTED_TOP_LEVEL", f"child under non-directory top-level entry: {rel}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key: {key}")
        result[key] = value
    return result


def _parse_json(data: bytes, code: str, label: str) -> Any:
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        _fail(code, f"{label}: invalid strict JSON: {exc}")


def _object(value: Any, code: str, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(code, f"{label}: expected an object")
    return value


def _string(value: Any, code: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        _fail(code, f"{label}: expected a non-empty string")
    return value


def _nonnegative_int(value: Any, code: str, label: str) -> int:
    if not _is_int(value) or value < 0:
        _fail(code, f"{label}: expected a non-negative integer")
    return value


def _positive_int(value: Any, code: str, label: str) -> int:
    if not _is_int(value) or value <= 0:
        _fail(code, f"{label}: expected a positive integer")
    return value


def _safe_relative(value: Any, code: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        _fail(code, f"{label}: expected a relative path")
    return _validate_path(value, is_dir=False, error_code=code)


def _resolve_expected_sha256(value: str | None, archive: Path) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        _fail("BAD_SHA256_ARGUMENT", "expected sha256 must be a digest or sidecar path")
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", candidate):
        return candidate.lower()
    sidecar = Path(candidate)
    if not sidecar.is_file():
        _fail("BAD_SHA256_ARGUMENT", "expected sha256 is neither a digest nor a readable sidecar")
    try:
        size = sidecar.stat().st_size
        if size > 4096:
            _fail("BAD_SHA256_ARGUMENT", "sha256 sidecar is too large")
        lines = [line.strip() for line in sidecar.read_text("utf-8").splitlines() if line.strip()]
    except (OSError, UnicodeError) as exc:
        _fail("BAD_SHA256_ARGUMENT", f"cannot read sha256 sidecar: {exc}")
    if len(lines) != 1:
        _fail("BAD_SHA256_ARGUMENT", "sha256 sidecar must contain exactly one entry")
    fields = lines[0].split()
    if len(fields) not in (1, 2) or not re.fullmatch(r"[0-9a-fA-F]{64}", fields[0]):
        _fail("BAD_SHA256_ARGUMENT", "malformed sha256 sidecar entry")
    if len(fields) == 2:
        declared = fields[1].lstrip("*")
        if Path(declared).name != archive.name:
            _fail("BAD_SHA256_ARGUMENT", "sha256 sidecar names a different archive")
    return fields[0].lower()


def _file_sha256(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                _fail("BUDGET_BYTES", "compressed archive exceeds size budget")
            digest.update(chunk)
    return total, digest.hexdigest()


class _Facts:
    def __init__(self) -> None:
        self.dirs: dict[str, int] = {}
        self.files: dict[str, dict[str, Any]] = {}
        self.symlinks: dict[str, dict[str, Any]] = {}
        self.metadata: dict[str, bytes] = {}
        self.member_count = 0
        self.total_bytes = 0


def _scan_archive(archive: Path) -> _Facts:
    facts = _Facts()
    seen: set[str] = set()
    try:
        with archive.open("rb") as raw:
            with tarfile.open(fileobj=raw, mode="r|gz") as tar:
                for member in tar:
                    facts.member_count += 1
                    if facts.member_count > MAX_MEMBERS:
                        _fail("BUDGET_MEMBERS", "archive member count exceeds budget")
                    if member.isdir():
                        kind = "dir"
                    elif member.issym():
                        kind = "symlink"
                    elif member.isreg():
                        kind = "file"
                    else:
                        _fail("UNSAFE_MEMBER_TYPE", "archive contains a device, hard link, FIFO, sparse, or other disallowed member")
                    raw_name = _validate_path(member.name, is_dir=(kind == "dir"))
                    if raw_name in seen:
                        _fail("DUPLICATE_MEMBER", f"duplicate archive member: {raw_name}")
                    seen.add(raw_name)
                    if raw_name == TOP:
                        if kind != "dir":
                            _fail("ARCHIVE_STRUCTURE", "top-level report-to-crash-verify is not a directory")
                        if member.mode != 0o755:
                            _fail("INVALID_MODE", "archive root directory mode must be 0755")
                        facts.dirs[""] = member.mode
                        continue
                    if not raw_name.startswith(TOP + "/"):
                        _fail("UNEXPECTED_TOP_LEVEL", "archive must contain one report-to-crash-verify top-level directory")
                    rel = raw_name[len(TOP) + 1 :]
                    _check_member_policy(rel, kind)
                    if kind == "dir":
                        if member.mode != 0o755:
                            _fail("INVALID_MODE", f"directory mode must be 0755: {rel}")
                        if member.size != 0:
                            _fail("ARCHIVE_STRUCTURE", f"directory has non-zero payload size: {rel}")
                        facts.dirs[rel] = member.mode
                    elif kind == "symlink":
                        target = _validate_symlink_target(rel, member.linkname)
                        if member.mode & 0o6000:
                            _fail("INVALID_MODE", f"symlink has setuid/setgid mode bits: {rel}")
                        if member.size != 0:
                            _fail("ARCHIVE_STRUCTURE", f"symlink has non-zero payload size: {rel}")
                        facts.symlinks[rel] = {"mode": member.mode, "target": target}
                    else:
                        if member.mode not in (0o644, 0o755):
                            _fail("INVALID_MODE", f"file mode must be 0644 or 0755: {rel}")
                        if not _is_int(member.size) or member.size < 0:
                            _fail("ARCHIVE_STRUCTURE", f"file has invalid declared size: {rel}")
                        facts.total_bytes += member.size
                        if facts.total_bytes > MAX_TOTAL_BYTES:
                            _fail("BUDGET_BYTES", "archive uncompressed bytes exceed budget")
                        if rel in METADATA_LIMITS and member.size > METADATA_LIMITS[rel]:
                            _fail("BUDGET_BYTES", f"metadata file exceeds size budget: {rel}")
                        stream = tar.extractfile(member)
                        if stream is None:
                            _fail("ARCHIVE_UNREADABLE", f"cannot read file member: {rel}")
                        digest = hashlib.sha256()
                        captured = bytearray() if rel in METADATA_LIMITS else None
                        actual = 0
                        while True:
                            chunk = stream.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            actual += len(chunk)
                            if actual > member.size:
                                _fail("SIZE_MISMATCH", f"archive member exceeded declared size: {rel}")
                            digest.update(chunk)
                            if captured is not None:
                                captured.extend(chunk)
                        if actual != member.size:
                            _fail("SIZE_MISMATCH", f"archive member size differs from header: {rel}")
                        facts.files[rel] = {
                            "mode": member.mode,
                            "size": actual,
                            "sha256": digest.hexdigest(),
                        }
                        if captured is not None:
                            facts.metadata[rel] = bytes(captured)
    except ArchiveError:
        raise
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, OSError, ValueError, OverflowError) as exc:
        _fail("ARCHIVE_UNREADABLE", f"cannot stream tar.gz archive: {exc}")
    if "" not in facts.dirs:
        _fail("ARCHIVE_STRUCTURE", "archive is missing the report-to-crash-verify top-level directory")
    expected_dirs = {""}
    for rel in list(facts.files) + list(facts.symlinks):
        parent = posixpath.dirname(rel)
        while parent:
            expected_dirs.add(parent)
            parent = posixpath.dirname(parent)
    actual_dirs = set(facts.dirs)
    extra_dirs = sorted(actual_dirs - expected_dirs)
    if extra_dirs:
        _fail("ARCHIVE_STRUCTURE", f"archive contains unneeded directory: {extra_dirs[0]}")
    missing_dirs = sorted(expected_dirs - actual_dirs)
    if missing_dirs:
        _fail("ARCHIVE_STRUCTURE", f"archive is missing implied directory: {missing_dirs[0]}")
    return facts


def _parse_marker(raw: bytes, *, prior_runtimes: tuple[tuple[str, str, str, str], ...] = ()) -> dict[str, Any]:
    marker = _object(_parse_json(raw, "MANIFEST_INVALID", "portable.json"), "MANIFEST_INVALID", "portable.json")
    if marker.get("schema_version") != 1 or isinstance(marker.get("schema_version"), bool):
        _fail("MANIFEST_INVALID", "portable.json: schema_version must be 1")
    if marker.get("product") != "report-to-crash-verify":
        _fail("MANIFEST_INVALID", "portable.json: unexpected product")
    version = _string(marker.get("version"), "MANIFEST_INVALID", "portable.json.version")
    if not _VERSION_RE.fullmatch(version):
        _fail("MANIFEST_INVALID", "portable.json: invalid version")
    target = _string(marker.get("target"), "MANIFEST_INVALID", "portable.json.target")
    if target not in ALLOWED_TARGETS:
        _fail("MANIFEST_INVALID", "portable.json: target is not a supported Linux target")
    if marker.get("os") != "linux":
        _fail("MANIFEST_INVALID", "portable.json: os must be linux")
    arch = marker.get("arch")
    if arch != TARGET_ARCH[target]:
        _fail("MANIFEST_INVALID", "portable.json: arch does not match target")
    python_info = _object(marker.get("python"), "MANIFEST_INVALID", "portable.json.python")
    runtime = _object(marker.get("runtime"), "MANIFEST_INVALID", "portable.json.runtime")
    # Candidate checks use only the current pins. Installed preflight may also
    # recognize complete historical tuples, never a mixture of their fields.
    current = (PINNED_PYTHON, PINNED_UPSTREAM['release_tag'], PYTHON_EXECUTABLE_ARCHIVE, PINNED_GLIBC)
    for py, tag, executable, glibc in (current, *prior_runtimes):
        asset = f"cpython-{py}+{tag}-{TARGET_TRIPLE[target]}-install_only.tar.gz"
        if (python_info.get('version') == py and python_info.get('executable') == executable
                and runtime.get('asset') == asset and runtime.get('minimum_glibc') == glibc):
            break
    else:
        _fail('MANIFEST_INVALID', 'portable.json: runtime does not match a supported Python/release/target')
    _positive_int(runtime.get("size"), "MANIFEST_INVALID", "portable.json.runtime.size")
    _hex(runtime.get("sha256"), 64, "MANIFEST_INVALID", "portable.json.runtime.sha256")
    commit = _string(marker.get("source_commit"), "MANIFEST_INVALID", "portable.json.source_commit")
    if not _HEX40.fullmatch(commit):
        _fail("MANIFEST_INVALID", "portable.json: source_commit must be a 40-character lowercase git sha")
    if not isinstance(marker.get("source_clean"), bool):
        _fail("MANIFEST_INVALID", "portable.json: source_clean must be a boolean")
    license_ref = _object(marker.get("license_index"), "MANIFEST_INVALID", "portable.json.license_index")
    if license_ref.get("path") != "licenses/INDEX.json":
        _fail("MANIFEST_INVALID", "portable.json: unexpected license index path")
    _hex(license_ref.get("sha256"), 64, "MANIFEST_INVALID", "portable.json.license_index.sha256")
    _positive_int(license_ref.get("files"), "MANIFEST_INVALID", "portable.json.license_index.files")
    _positive_int(license_ref.get("bytes"), "MANIFEST_INVALID", "portable.json.license_index.bytes")
    notice_ref = _object(marker.get("third_party_notices"), "MANIFEST_INVALID", "portable.json.third_party_notices")
    if notice_ref.get("path") != "THIRD_PARTY_NOTICES":
        _fail("MANIFEST_INVALID", "portable.json: unexpected third-party notices path")
    _hex(notice_ref.get("sha256"), 64, "MANIFEST_INVALID", "portable.json.third_party_notices.sha256")
    members = marker.get("members")
    if not isinstance(members, list) or not members:
        _fail("MANIFEST_INVALID", "portable.json: members must be a non-empty list")
    seen: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(members):
        where = f"portable.json.members[{index}]"
        entry = _object(item, "MANIFEST_INVALID", where)
        path = _safe_relative(entry.get("path"), "MANIFEST_INVALID", f"{where}.path")
        if path == "portable.json":
            _fail("MANIFEST_INVALID", "portable.json: members must not list portable.json")
        if path in seen:
            _fail("MANIFEST_INVALID", f"portable.json: duplicate member path: {path}")
        kind = entry.get("type")
        if kind == "file":
            size = _nonnegative_int(entry.get("size"), "MANIFEST_INVALID", f"{where}.size")
            mode = entry.get("mode")
            if not isinstance(mode, str) or not _MODE_RE.fullmatch(mode):
                _fail("MANIFEST_INVALID", f"{where}.mode: must be 0644 or 0755")
            digest = _hex(entry.get("sha256"), 64, "MANIFEST_INVALID", f"{where}.sha256")
            seen[path] = {"type": "file", "size": size, "mode": int(mode, 8), "sha256": digest}
        elif kind == "symlink":
            target = _validate_symlink_target(path, entry.get("target"))
            seen[path] = {"type": "symlink", "target": target}
        else:
            _fail("MANIFEST_INVALID", f"{where}.type: must be file or symlink")
    marker["_checked_members"] = seen
    return marker


def _require_metadata(facts: _Facts, path: str) -> bytes:
    if path not in facts.files or path not in facts.metadata:
        _fail("MISSING_REQUIRED_MEMBER", f"required file is missing or not regular: {path}")
    return facts.metadata[path]


def _validate_basic_required(facts: _Facts, marker: dict[str, Any]) -> None:
    for path in sorted(REQUIRED_FILES):
        if path not in facts.files or path in facts.symlinks:
            _fail("MISSING_REQUIRED_MEMBER", f"required file is missing or not regular: {path}")
    for path in ("SKILL.md", "LICENSE", "NOTICE", "bin/rtc"):
        if facts.files[path]["size"] == 0:
            _fail("EMPTY_REQUIRED_FILE", f"required file is empty: {path}")
    for path in ("portable.json", "VERSION", "THIRD_PARTY_NOTICES", "licenses/INDEX.json"):
        if facts.files[path]["mode"] != 0o644:
            _fail("INVALID_MODE", f"metadata file mode must be 0644: {path}")
    if facts.files["bin/rtc"]["mode"] != 0o755:
        _fail("INVALID_MODE", "bin/rtc mode must be 0755")
    if facts.files[PYTHON_EXECUTABLE_ARCHIVE]["mode"] != 0o755:
        _fail("INVALID_MODE", "bundled Python executable mode must be 0755")
    version_raw = _require_metadata(facts, "VERSION")
    try:
        version_text = version_raw.decode("utf-8")
    except UnicodeError:
        _fail("VERSION_MISMATCH", "VERSION is not valid UTF-8")
    expected_version = marker["version"]
    if version_text not in (expected_version, expected_version + "\n"):
        _fail("VERSION_MISMATCH", "VERSION does not match portable.json version")
    notice_raw = _require_metadata(facts, "THIRD_PARTY_NOTICES")
    try:
        notice_text = notice_raw.decode("utf-8")
    except UnicodeError:
        _fail("NOTICE_EMPTY", "THIRD_PARTY_NOTICES is not valid UTF-8")
    if not notice_text.strip():
        _fail("NOTICE_EMPTY", "THIRD_PARTY_NOTICES must be non-empty")
    if _digest(notice_raw) != marker["third_party_notices"]["sha256"]:
        _fail("NOTICE_HASH_MISMATCH", "THIRD_PARTY_NOTICES hash differs from portable.json")
    sections = notice_text.split("\n5. Source access\n")
    if len(sections) != 2 or not sections[0].strip():
        _fail("SOURCE_ACCESS_INVALID", "expected one source access section after the inventory")
    binding, _, guide = sections[1].partition("\n\n")
    state = "clean" if marker["source_clean"] else "dirty; local changes are not represented"
    if binding.split("\n") != [
        f"RTC {marker['version']} ({marker['target']})",
        f"Skill, launcher and build scripts ({state}):",
        f"https://github.com/kwins666/ReportToCrashVerify/tree/{marker['source_commit']}",
    ]:
        _fail("SOURCE_ACCESS_INVALID", "source access header differs from build metadata")
    if _digest(guide.encode("utf-8")) != PINNED_SOURCE_ACCESS:
        _fail("SOURCE_ACCESS_INVALID", "source access instructions differ from the pinned text")


def _validate_license_index(facts: _Facts, marker: dict[str, Any]) -> None:
    index_raw = _require_metadata(facts, "licenses/INDEX.json")
    if _digest(index_raw) != marker["license_index"]["sha256"]:
        _fail("LICENSE_INDEX_HASH_MISMATCH", "licenses/INDEX.json hash differs from portable.json")
    index = _object(_parse_json(index_raw, "LICENSE_INDEX_INVALID", "licenses/INDEX.json"),
                    "LICENSE_INDEX_INVALID", "licenses/INDEX.json")
    if index.get("schema_version") != 1 or isinstance(index.get("schema_version"), bool):
        _fail("LICENSE_INDEX_INVALID", "license index schema_version must be 1")
    if index.get("product") != "report-to-crash-verify":
        _fail("LICENSE_INDEX_INVALID", "license index product mismatch")
    if index.get("target") != marker["target"]:
        _fail("LICENSE_INDEX_INVALID", "license index target differs from portable.json")
    if index.get("python_version") != PINNED_PYTHON:
        _fail("LICENSE_INDEX_INVALID", "license index python_version mismatch")
    upstream = _object(index.get("upstream"), "LICENSE_INDEX_INVALID", "license index upstream")
    for key, expected in PINNED_UPSTREAM.items():
        if upstream.get(key) != expected:
            _fail("LICENSE_INDEX_INVALID", f"license index upstream.{key} mismatch")
    if index.get("notice_file") != "THIRD_PARTY_NOTICES":
        _fail("LICENSE_INDEX_INVALID", "license index notice_file mismatch")
    entries_raw = index.get("entries")
    if not isinstance(entries_raw, list):
        _fail("LICENSE_INDEX_INVALID", "license index entries must be a list")
    entries: dict[str, dict[str, Any]] = {}
    categories: dict[str, int] = {key: 0 for key in EXPECTED_LICENSE_CATEGORIES}
    for position, raw_entry in enumerate(entries_raw):
        where = f"licenses/INDEX.json.entries[{position}]"
        entry = _object(raw_entry, "LICENSE_INDEX_INVALID", where)
        category = entry.get("category")
        if category not in EXPECTED_LICENSE_CATEGORIES:
            _fail("LICENSE_INDEX_INVALID", f"{where}: unknown license category")
        categories[category] += 1
        _string(entry.get("component"), "LICENSE_INDEX_INVALID", f"{where}.component")
        mirror_path = _safe_relative(entry.get("mirror_path"), "LICENSE_INDEX_INVALID", f"{where}.mirror_path")
        expected_prefix = _CATEGORY_PREFIX[category]
        if not mirror_path.startswith(expected_prefix) or mirror_path == "licenses/INDEX.json":
            _fail("LICENSE_INDEX_INVALID", f"{where}: mirror_path is outside its category prefix")
        if mirror_path in entries:
            _fail("LICENSE_INDEX_INVALID", f"duplicate license mirror entry: {mirror_path}")
        size = _positive_int(entry.get("size"), "LICENSE_INDEX_INVALID", f"{where}.size")
        digest = _hex(entry.get("sha256"), 64, "LICENSE_INDEX_INVALID", f"{where}.sha256")
        _string(entry.get("source"), "LICENSE_INDEX_INVALID", f"{where}.source")
        source_path = _string(entry.get("source_path"), "LICENSE_INDEX_INVALID", f"{where}.source_path")
        entries[mirror_path] = {
            "category": category, "size": size, "sha256": digest,
            "source_path": source_path,
        }
    if len(entries_raw) != EXPECTED_LICENSE_TOTAL or categories != EXPECTED_LICENSE_CATEGORIES:
        _fail("LICENSE_INDEX_INVALID", "license index must contain 54 entries with the expected category counts")
    if len(entries) != EXPECTED_LICENSE_TOTAL:
        _fail("LICENSE_INDEX_INVALID", "license index contains duplicate mirror paths")
    totals = _object(index.get("totals"), "LICENSE_INDEX_INVALID", "license index totals")
    expected_bytes = sum(item["size"] for item in entries.values())
    expected_unique = len({item["sha256"] for item in entries.values()})
    if (
        totals.get("license_or_attribution_files") != len(entries)
        or totals.get("bytes") != expected_bytes
        or totals.get("unique_content_hashes") != expected_unique
    ):
        _fail("LICENSE_INDEX_INVALID", "license index totals do not match entries")
    if (
        marker["license_index"]["files"] != len(entries)
        or marker["license_index"]["bytes"] != expected_bytes
    ):
        _fail("LICENSE_INDEX_INVALID", "portable.json license counts differ from license index totals")
    # Actual files in licenses/, excluding INDEX.json, must be exactly the indexed mirrors.
    actual_license_files = {
        rel for rel in facts.files
        if rel.startswith("licenses/") and rel != "licenses/INDEX.json"
    }
    actual_license_symlinks = {
        rel for rel in facts.symlinks if rel.startswith("licenses/")
    }
    missing = sorted(set(entries) - actual_license_files)
    if missing:
        _fail("MISSING_LICENSE_MIRROR", f"indexed license mirror is missing: {missing[0]}")
    extra = sorted(actual_license_files - set(entries))
    if extra:
        _fail("UNINDEXED_LICENSE_FILE", f"archive contains unindexed license file: {extra[0]}")
    if actual_license_symlinks:
        _fail("UNINDEXED_LICENSE_FILE", f"license mirror may not be a symlink: {sorted(actual_license_symlinks)[0]}")
    for mirror_path, item in entries.items():
        actual = facts.files[mirror_path]
        if actual["size"] != item["size"]:
            _fail("LICENSE_SIZE_MISMATCH", f"license mirror size mismatch: {mirror_path}")
        if actual["sha256"] != item["sha256"]:
            _fail("LICENSE_HASH_MISMATCH", f"license mirror hash mismatch: {mirror_path}")
        _validate_license_source(facts, item, mirror_path)
    duplicates = index.get("in_place_duplicates")
    if not isinstance(duplicates, list) or len(duplicates) != EXPECTED_IN_PLACE_DUPLICATES:
        _fail("LICENSE_INDEX_INVALID", "license index must record 20 in-place duplicates")
    seen_sources: set[str] = set()
    seen_targets: set[str] = set()
    for position, raw_dup in enumerate(duplicates):
        where = f"licenses/INDEX.json.in_place_duplicates[{position}]"
        dup = _object(raw_dup, "LICENSE_INDEX_INVALID", where)
        source_path = _safe_relative(dup.get("source_path"), "LICENSE_INDEX_INVALID", f"{where}.source_path")
        if not source_path.startswith("python/lib/python3.14/site-packages/pip/_vendor/"):
            _fail("LICENSE_INDEX_INVALID", f"{where}: source_path is outside pip vendor tree")
        mapped_to = _safe_relative(dup.get("mapped_to"), "LICENSE_INDEX_INVALID", f"{where}.mapped_to")
        if mapped_to not in entries or not mapped_to.startswith("licenses/runtime/pip/"):
            _fail("LICENSE_INDEX_INVALID", f"{where}: mapped_to is missing from pip mirror")
        if source_path in seen_sources or mapped_to in seen_targets:
            _fail("LICENSE_INDEX_INVALID", f"{where}: duplicate in-place mapping")
        seen_sources.add(source_path)
        seen_targets.add(mapped_to)
        size = _positive_int(dup.get("size"), "LICENSE_INDEX_INVALID", f"{where}.size")
        digest = _hex(dup.get("sha256"), 64, "LICENSE_INDEX_INVALID", f"{where}.sha256")
        target_entry = entries[mapped_to]
        if size != target_entry["size"] or digest != target_entry["sha256"]:
            _fail("LICENSE_INDEX_INVALID", f"{where}: mapping hashes/sizes differ from the mirror")
        archive_path = "runtime/" + source_path
        if archive_path not in facts.files:
            _fail("MISSING_LICENSE_SOURCE", f"in-place pip license is missing: {archive_path}")
        actual = facts.files[archive_path]
        if actual["size"] != size or actual["sha256"] != digest:
            _fail("LICENSE_SOURCE_MISMATCH", f"in-place pip license differs from index: {archive_path}")


def _validate_license_source(facts: _Facts, item: dict[str, Any], mirror_path: str) -> None:
    category = item["category"]
    source_path = item["source_path"]
    if category == "runtime-provider-component-license":
        if "/" in source_path or "\\" in source_path or source_path in ("", ".", ".."):
            _fail("LICENSE_INDEX_INVALID", f"{mirror_path}: invalid upstream source path")
        return
    if category in ("cpython-stdlib-license", "pip-license-or-attribution"):
        if not isinstance(source_path, str) or not source_path.startswith("python/"):
            _fail("LICENSE_INDEX_INVALID", f"{mirror_path}: runtime source_path must be inside runtime archive")
        _validate_path(source_path, is_dir=False, error_code="LICENSE_INDEX_INVALID")
        archive_path = "runtime/" + source_path
    else:  # python-package-license
        if not isinstance(source_path, str) or ".dist-info/licenses/" not in source_path:
            _fail("LICENSE_INDEX_INVALID", f"{mirror_path}: package source_path must be a wheel dist-info license member")
        _validate_path(source_path, is_dir=False, error_code="LICENSE_INDEX_INVALID")
        archive_path = "runtime/python/lib/python3.14/site-packages/" + source_path
    if archive_path not in facts.files:
        _fail("MISSING_LICENSE_SOURCE", f"in-place runtime license is missing: {archive_path}")
    actual = facts.files[archive_path]
    if actual["size"] != item["size"]:
        _fail("LICENSE_SOURCE_MISMATCH", f"in-place runtime license size mismatch: {archive_path}")
    if actual["sha256"] != item["sha256"]:
        _fail("LICENSE_SOURCE_MISMATCH", f"in-place runtime license hash mismatch: {archive_path}")


def _validate_members(facts: _Facts, marker: dict[str, Any]) -> None:
    marker_members: dict[str, dict[str, Any]] = marker["_checked_members"]
    actual_payload = (set(facts.files) | set(facts.symlinks)) - {"portable.json"}
    actual_paths = set(actual_payload)
    missing = sorted(actual_paths - set(marker_members))
    if missing:
        _fail("UNEXPECTED_MEMBER", f"archive member is not listed in portable.json: {missing[0]}")
    ghost = sorted(set(marker_members) - actual_paths)
    if ghost:
        _fail("MISSING_MEMBER", f"portable.json lists a missing archive member: {ghost[0]}")
    for rel, expected in marker_members.items():
        if expected["type"] == "file":
            if rel not in facts.files:
                _fail("MEMBER_TYPE_MISMATCH", f"manifest expects regular file: {rel}")
            actual = facts.files[rel]
            if actual["mode"] != expected["mode"]:
                _fail("MODE_MISMATCH", f"archive file mode differs from portable.json: {rel}")
            if actual["size"] != expected["size"]:
                _fail("SIZE_MISMATCH", f"archive file size differs from portable.json: {rel}")
            if actual["sha256"] != expected["sha256"]:
                _fail("HASH_MISMATCH", f"archive file hash differs from portable.json: {rel}")
        else:
            if rel not in facts.symlinks:
                _fail("MEMBER_TYPE_MISMATCH", f"manifest expects symlink: {rel}")
            actual = facts.symlinks[rel]
            if actual["target"] != expected["target"]:
                _fail("SYMLINK_MISMATCH", f"archive symlink target differs from portable.json: {rel}")


def _check_archive(archive: Path, *, expected_target: str | None = None,
                   expected_version: str | None = None, expected_sha256: str | None = None) -> dict[str, Any]:
    archive = Path(archive)
    try:
        stat_result = archive.stat()
    except OSError:
        _fail("ARCHIVE_NOT_FOUND", f"archive is missing or unreadable: {archive.name}")
    if not archive.is_file():
        _fail("ARCHIVE_NOT_FOUND", f"archive is not a regular file: {archive.name}")
    if stat_result.st_size <= 0:
        _fail("ARCHIVE_UNREADABLE", "archive is empty")
    if stat_result.st_size > MAX_ARCHIVE_BYTES:
        _fail("BUDGET_BYTES", "compressed archive exceeds size budget")
    archive_size, archive_sha = _file_sha256(archive)
    expected_digest = _resolve_expected_sha256(expected_sha256, archive)
    if expected_digest is not None and expected_digest != archive_sha:
        _fail("ARCHIVE_SHA256_MISMATCH", "archive sha256 differs from expected digest")
    facts = _scan_archive(archive)
    marker_raw = _require_metadata(facts, "portable.json")
    marker = _parse_marker(marker_raw)
    if expected_target is not None and marker["target"] != expected_target:
        _fail("TARGET_MISMATCH", "portable.json target differs from expected target")
    if expected_version is not None and marker["version"] != expected_version:
        _fail("VERSION_MISMATCH", "portable.json version differs from expected version")
    _validate_basic_required(facts, marker)
    _validate_license_index(facts, marker)
    _validate_members(facts, marker)
    return {
        "success": True,
        "archive_name": archive.name,
        "archive_size": archive_size,
        "archive_sha256": archive_sha,
        "version": marker["version"],
        "target": marker["target"],
        "source_commit": marker["source_commit"],
        "source_clean": marker["source_clean"],
        "members": len(marker["_checked_members"]),
        "files": len(facts.files) - 1,
        "symlinks": len(facts.symlinks),
        "directories": len(facts.dirs),
        "license_entries": EXPECTED_LICENSE_TOTAL,
        "errors": [],
    }


def check_archive(archive: str | os.PathLike[str], *,
                  expected_target: str | None = None,
                  expected_version: str | None = None,
                  expected_sha256: str | None = None) -> dict[str, Any]:
    """Validate ``archive`` read-only and return a stable result object.

    ``expected_sha256`` may be a raw 64-hex digest or a path to a one-entry
    ``.sha256`` sidecar. All expected checks are optional; the internal
    structural checks always run. Failures are returned as
    ``{"success": False, "errors": [{"code": ..., "message": ...}]}``.
    """
    archive_path = Path(archive)
    try:
        return _check_archive(
            archive_path,
            expected_target=expected_target,
            expected_version=expected_version,
            expected_sha256=expected_sha256,
        )
    except ArchiveError as exc:
        return {
            "success": False,
            "archive_name": archive_path.name,
            "errors": [{"code": exc.code, "message": exc.message}],
        }
    except Exception as exc:  # noqa: BLE001 - a malformed archive must fail closed as JSON
        return {
            "success": False,
            "archive_name": archive_path.name,
            "errors": [{"code": "ARCHIVE_UNREADABLE", "message": f"archive validation failed: {type(exc).__name__}"}],
        }


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _UsageError(message)


def _emit(result: dict[str, Any]) -> None:
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path, help="portable tar.gz archive to validate (read-only)")
    parser.add_argument("--target", choices=ALLOWED_TARGETS, help="expected target id")
    parser.add_argument("--version", help="expected product version")
    parser.add_argument("--sha256", dest="sha256", help="expected archive sha256 (64 hex) or path to .sha256 sidecar")
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        _emit({"success": False, "errors": [{"code": "BAD_ARGUMENTS", "message": str(exc)}]})
        return 1
    result = check_archive(
        args.archive,
        expected_target=args.target,
        expected_version=args.version,
        expected_sha256=args.sha256,
    )
    _emit(result)
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

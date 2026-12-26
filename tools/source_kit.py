#!/usr/bin/env python3
"""Build or verify an offline source backup kit for the pinned Linux runtime.

Building verifies fixed upstream archive digests from a local input directory;
it never downloads, uploads, installs, or publishes. Verification streams the
kit and checks its manifest, file set, document digests and pinned source bytes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from typing import Any, Iterable, Mapping
import zlib


ROOT = Path(__file__).resolve().parents[1]
KIT_TOP = "rtc-source-kit"
REPOSITORY = "https://github.com/kwins666/ReportToCrashVerify"
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
MAX_META = 1024 * 1024

SOURCE_PINS: tuple[dict[str, Any], ...] = (
    {
        "name": "db-6.0.19.tar.gz",
        "size": 36541923,
        "sha256": "2917c28f60903908c2ca4587ded1363b812c4e830a5326aaa77c9879d13ae18e",
        "origin": "https://ftp.osuosl.org/pub/blfs/conglomeration/db/db-6.0.19.tar.gz",
        "purpose": "Berkeley DB 6.0.19 sources, license and build tree for the statically included _dbm code.",
        "license_notice": "Original LICENSE is retained inside the archive; Sleepycat terms include source availability.",
    },
    {
        "name": "Python-3.14.11.tar.xz",
        "size": 24249692,
        "sha256": "700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335",
        "origin": "https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz",
        "purpose": "CPython 3.14.11 including Modules/_dbmmodule.c and the standard library before provider changes.",
        "license_notice": "Original LICENSE and component notices are retained inside the archive.",
    },
    {
        "name": "pbs.tar.gz",
        "size": 420406,
        "sha256": "aac4c770bdc0cb225ef78ad2766f6b56e0a727288c90be93c483dd646bce6fd3",
        "origin": "https://codeload.github.com/astral-sh/python-build-standalone/tar.gz/e71e6429170678ded6b7c5033cb9a71254df6260",
        "purpose": "python-build-standalone 20261215 source: download pins, build scripts, extension rules and patch set.",
        "license_notice": "MPL-2.0 root LICENSE applies to files bearing provider MPL notices; original texts are retained.",
    },
    {
        "name": "pip-26.3.1.tar.gz",
        "size": 1934584,
        "sha256": "ee241985dd691cdaad474d27452e5014a546fb24b174c8b6419f8b77792c6a79",
        "origin": "https://files.pythonhosted.org/packages/a0/8b/08f444d34df3d628402a0ab6ba23de930808fe69f56f4a6cd25aecbf7609/pip-26.3.1.tar.gz",
        "purpose": "pip 26.3.1 source including the vendored certifi copy and its original notice.",
        "license_notice": "Original pip and vendored license/attribution files are retained, including the MPL certificate-data notice.",
    },
    {
        "name": "certifi-2026.10.23.tar.gz",
        "size": 136225,
        "sha256": "a9895e6e2758b371e0545e321a3a8fd1fcfd9829ada8824a936dfb16aaaf36cd",
        "origin": "https://files.pythonhosted.org/packages/fd/11/b524cbd9bbdaca58608e4cf4053fd463417549e1959fa8d3aa18319f9555/certifi-2026.10.23.tar.gz",
        "purpose": "certifi 2026.10.23 source distribution with cacert.pem and its original MPL-2.0 notice.",
        "license_notice": "The certificate bundle notice identifies MPL-2.0 for Mozilla-derived certificate data; LICENSE is retained.",
    },
    {
        "name": "certifi-2026.10.23-source.tar.gz",
        "size": 136235,
        "sha256": "2780dc8e8ee06a835e0f0285d9e234edc56dbabdfbc0ec2195b9ee93dc0f8ff8",
        "origin": "https://github.com/certifi/python-certifi/archive/refs/tags/2026.10.23.tar.gz",
        "purpose": "certifi tag 2026.10.23 archive from commit b60466c9f2882d9cf088943c650b0faac06c080c (tree 57dea1bac39c956953b2ce1991cb3d9f90feebfb), retaining LICENSE, certifi/cacert.pem, Makefile, strip-non-ascii and .github files (not Git history).",
        "license_notice": "MPL-2.0 LICENSE and source headers/tooling are retained from pinned tag 2026.10.23.",
    },
)


class SourceKitError(ValueError):
    """A backup input or archive violates the reviewed source-kit contract."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _source_entries(pins: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    entries = []
    seen = set()
    for pin in pins:
        name = pin["name"]
        if (not isinstance(name, str) or not name or "/" in name or "\\" in name
                or name in (".", "..") or "\x00" in name):
            raise SourceKitError("INVALID_CONTRACT", "invalid source filename")
        if name in seen:
            raise SourceKitError("INVALID_CONTRACT", f"duplicate source filename: {name}")
        seen.add(name)
        entries.append(
            {
                "name": name,
                "path": f"sources/{name}",
                "size": pin["size"],
                "sha256": pin["sha256"],
                "origin": pin["origin"],
                "purpose": pin["purpose"],
                "license_notice": pin["license_notice"],
            }
        )
    if not entries:
        raise SourceKitError("INVALID_CONTRACT", "source contract is empty")
    return entries


def _render_manifest(version: str, source_commit: str,
                     pins: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    sources = _source_entries(pins)
    return {
        "schema_version": 1,
        "product": "report-to-crash-verify",
        "kind": "source-backup-kit",
        "version": version,
        "review_status": "pending",
        "project_source": {
            "repository": REPOSITORY,
            "commit": source_commit,
            "tree_url": f"{REPOSITORY}/tree/{source_commit}",
        },
        "sources": sources,
        "total_source_bytes": sum(item["size"] for item in sources),
        "limitations": [
            "Engineering source snapshot and availability backup, not a legal certification or installable Skill.",
            "License applicability, complete corresponding-source scope and distribution review remain owned by the project owner.",
            "Verify the downloaded archive against trusted release evidence before relying on its contents.",
        ],
    }


def _render_readme(version: str, source_commit: str,
                   pins: Iterable[Mapping[str, Any]]) -> bytes:
    sources = _source_entries(pins)
    lines = [
        "REPORT-TO-CRASH-VERIFY SOURCE BACKUP KIT",
        "========================================",
        "",
        f"Version: {version}",
        f"Project source commit: {source_commit}",
        f"Project source location: {REPOSITORY}/tree/{source_commit}",
        "Review status: pending.",
        "",
        "This kit backs up upstream source archives corresponding to the Linux",
        "portable runtime pinned by python-build-standalone 20261215.",
        "The project's own Skill/scripts source is not in sources/; retrieve",
        "it at the project source location above or the release source archive.",
        "It is not installable software and is not required to run the Skill.",
        "It is a source snapshot for availability and review, not legal advice",
        "or a completed legal sign-off. No code in this kit is executed.",
        "",
        "Before trusting a downloaded copy, verify this archive against the",
        "independently confirmed release evidence (release commit, publisher",
        "attestation and release membership when available). Then extract it",
        "and from this top directory run:",
        "",
        "  sha256sum --check --strict SHA256SUMS",
        "",
        "The archive itself is accompanied by a SHA-256 sidecar; that sidecar",
        "verifies transfer integrity, not publisher identity.",
        "",
        f"The {len(sources)} archives under sources/ are retained byte-for-byte.",
        "Their internal paths, license files, notices and source headers were",
        "not rewritten. The exact origin, purpose, license notice and SHA-256",
        "for each archive follow and are also recorded in SOURCES.json.",
        "",
        "Scope notes for the owner and reviewers:",
        "- Berkeley DB 6.0.19 is statically included in the Linux _dbm modules.",
        "  Its original LICENSE and source archive remain separate from RTC.",
        "- CPython and the pinned provider patch/build set are distinct inputs.",
        "- Provider files bearing MPL notices, the pip-vendored certificate data",
        "  and certifi's tag source retain their original notices. The Git tag",
        "  snapshot supplies certifi's Makefile and strip-non-ascii tooling in",
        "  addition to the PyPI source distribution.",
        "- Fixity here does not establish that every accompanying-work or MPL",
        "  review question is settled. The owner records that decision separately.",
        "",
        "Sources:",
    ]
    for item in sources:
        lines += [
            "",
            f"- {item['path']}",
            f"  Size: {item['size']} bytes",
            f"  SHA-256: {item['sha256']}",
            f"  Origin: {item['origin']}",
            f"  Purpose: {item['purpose']}",
            f"  Notice: {item['license_notice']}",
        ]
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def _json_document(document: Mapping[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def _documents(version: str, commit: str,
               pins: Iterable[Mapping[str, Any]]) -> tuple[dict[str, bytes], list[dict[str, Any]]]:
    entries = _source_entries(pins)
    readme = _render_readme(version, commit, pins)
    manifest = _json_document(_render_manifest(version, commit, pins))
    lines = []
    for name, data in sorted({"README.txt": readme, "SOURCES.json": manifest}.items()):
        lines.append(f"{_sha256_bytes(data)}  {name}")
    for item in entries:
        lines.append(f"{item['sha256']}  {item['path']}")
    checksum_files = {"README.txt": readme, "SOURCES.json": manifest,
                      "SHA256SUMS": ("\n".join(sorted(lines)) + "\n").encode("utf-8")}
    return checksum_files, entries


def _validate_version_commit(version: Any, source_commit: Any) -> None:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise SourceKitError("INVALID_VERSION", "invalid source kit version")
    if not isinstance(source_commit, str) or not _HEX40.fullmatch(source_commit):
        raise SourceKitError("INVALID_COMMIT", "source_commit must be a 40-character lowercase git sha")


def _tar_file(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def build_source_kit(*, inputs_dir: Path, out_dir: Path, version: str,
                     source_commit: str,
                     pins: Iterable[Mapping[str, Any]] = SOURCE_PINS) -> dict[str, Any]:
    """Validate pinned source bytes and write a deterministic source backup kit."""
    _validate_version_commit(version, source_commit)
    pins = tuple(pins)
    entries = _source_entries(pins)
    inputs_dir, out_dir = Path(inputs_dir), Path(out_dir)
    payloads: dict[str, bytes] = {}
    for item in entries:
        path = inputs_dir / item["name"]
        try:
            info = path.lstat()
        except OSError as exc:
            raise SourceKitError("SOURCE_MISSING", f"missing source: {path} ({exc})") from exc
        if not stat.S_ISREG(info.st_mode):
            raise SourceKitError("SOURCE_INVALID", f"source is missing or not a regular file: {path}")
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise SourceKitError("SOURCE_MISSING", f"cannot read source {path}: {exc}") from exc
        if len(data) != item["size"]:
            raise SourceKitError("SOURCE_SIZE_MISMATCH",
                                 f"source size mismatch: {item['name']} ({len(data)} != {item['size']})")
        if _sha256_bytes(data) != item["sha256"]:
            raise SourceKitError("SOURCE_HASH_MISMATCH", f"source hash mismatch: {item['name']}")
        payloads[item["name"]] = data

    docs, entries = _documents(version, source_commit, pins)
    archive_name = f"rtc-{version}-source-kit.tar.gz"
    archive = out_dir / archive_name
    sidecar = out_dir / (archive_name + ".sha256")
    if any(os.path.lexists(path) for path in (archive, sidecar)):
        raise SourceKitError("OUTPUT_EXISTS", "output archive or sidecar already exists")
    out_dir.mkdir(parents=True, exist_ok=True)
    temporary = out_dir / f".{archive_name}.tmp"
    if os.path.lexists(temporary):
        raise SourceKitError("OUTPUT_EXISTS", "temporary output already exists")
    try:
        with temporary.open("xb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    for directory in (KIT_TOP,):
                        info = tarfile.TarInfo(directory)
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        info.mtime = 0
                        tar.addfile(info)
                    for name in ("README.txt", "SOURCES.json", "SHA256SUMS"):
                        _tar_file(tar, f"{KIT_TOP}/{name}", docs[name])
                    sources_info = tarfile.TarInfo(f"{KIT_TOP}/sources")
                    sources_info.type = tarfile.DIRTYPE
                    sources_info.mode = 0o755
                    sources_info.uid = sources_info.gid = 0
                    sources_info.uname = sources_info.gname = ""
                    sources_info.mtime = 0
                    tar.addfile(sources_info)
                    for item in entries:
                        _tar_file(tar, f"{KIT_TOP}/{item['path']}", payloads[item["name"]])
        digest = _sha256_file(temporary)
        size = temporary.stat().st_size
        os.replace(temporary, archive)
        try:
            with sidecar.open("x", encoding="ascii", newline="\n") as stream:
                stream.write(f"{digest}  {archive_name}\n")
        except Exception:
            archive.unlink(missing_ok=True)
            sidecar.unlink(missing_ok=True)
            raise
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return {
        "success": True,
        "archive": str(archive),
        "sidecar": str(sidecar),
        "archive_name": archive_name,
        "size": size,
        "sha256": digest,
        "version": version,
        "source_commit": source_commit,
        "sources": len(entries),
        "source_bytes": sum(item["size"] for item in entries),
        "review_status": "pending",
    }


def _fail(code: str, message: str) -> None:
    raise SourceKitError(code, message)


def check_source_kit(archive: str | os.PathLike[str], *,
                     expected_version: str | None = None,
                     expected_source_commit: str | None = None,
                     expected_sha256: str | None = None,
                     pins: Iterable[Mapping[str, Any]] = SOURCE_PINS) -> dict[str, Any]:
    """Validate a downloaded kit without extracting it; return structured errors."""
    try:
        archive = Path(archive)
        if expected_sha256 is not None and not _HEX64.fullmatch(expected_sha256):
            _fail("INVALID_EXPECTED_SHA256", "expected sha256 must be 64 lowercase hex digits")
        if archive.is_symlink() or not archive.is_file():
            _fail("ARCHIVE_INVALID", "source kit archive is missing or not a regular file")
        pins = tuple(pins)
        entries = _source_entries(pins)
        pins_by_path = {item["path"]: item for item in entries}
        docs_allowed = {"README.txt", "SOURCES.json", "SHA256SUMS"}
        allowed_files = ({f"{KIT_TOP}/{name}" for name in docs_allowed}
                         | {f"{KIT_TOP}/{name}" for name in pins_by_path})
        allowed_dirs = {KIT_TOP, f"{KIT_TOP}/sources"}
        actual_digest = _sha256_file(archive)
        if expected_sha256 is not None and actual_digest != expected_sha256:
            _fail("SHA256_MISMATCH", "downloaded source kit does not match expected sha256")
        seen: set[str] = set()
        documents: dict[str, bytes] = {}
        source_digests: dict[str, tuple[int, str]] = {}
        try:
            with archive.open("rb", buffering=0) as raw:
                with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
                    with tarfile.open(fileobj=gz, mode="r|") as tar:
                        members = 0
                        for member in tar:
                            members += 1
                            if members > len(allowed_files) + len(allowed_dirs) + 8:
                                _fail("ARCHIVE_INVALID", "too many archive members")
                            name = member.name
                            if (not isinstance(name, str) or "\x00" in name or "\\" in name
                                    or name.startswith("/") or ".." in name.split("/")
                                    or name.endswith("/") and name not in allowed_dirs):
                                _fail("ARCHIVE_INVALID", f"unsafe or unexpected archive member: {name!r}")
                            if name in seen:
                                _fail("ARCHIVE_INVALID", f"duplicate archive member: {name}")
                            seen.add(name)
                            if name in allowed_dirs:
                                if not member.isdir() or stat.S_IMODE(member.mode) != 0o755:
                                    _fail("ARCHIVE_INVALID", f"invalid directory member: {name}")
                                if (member.uid != 0 or member.gid != 0 or member.mtime != 0
                                        or member.uname not in ("", None) or member.gname not in ("", None)):
                                    _fail("ARCHIVE_INVALID", f"non-canonical directory metadata: {name}")
                                continue
                            if name not in allowed_files:
                                _fail("ARCHIVE_INVALID", f"unexpected archive member: {name}")
                            if (not member.isfile() or member.issym() or member.islnk()
                                    or stat.S_IMODE(member.mode) != 0o644):
                                _fail("ARCHIVE_INVALID", f"invalid file type or mode: {name}")
                            if (member.uid != 0 or member.gid != 0 or member.mtime != 0
                                    or member.uname not in ("", None) or member.gname not in ("", None)):
                                _fail("ARCHIVE_INVALID", f"non-canonical file metadata: {name}")
                            relative = name[len(KIT_TOP) + 1:]
                            if relative in docs_allowed:
                                limit = MAX_META
                            else:
                                limit = pins_by_path[relative]["size"]
                            if member.size < 0 or member.size > limit:
                                _fail("ARCHIVE_INVALID", f"member size exceeds contract: {name}")
                            extracted = tar.extractfile(member)
                            if extracted is None:
                                _fail("ARCHIVE_INVALID", f"cannot read archive member: {name}")
                            data = extracted.read()
                            if len(data) != member.size:
                                _fail("ARCHIVE_INVALID", f"truncated archive member: {name}")
                            if relative in docs_allowed:
                                documents[relative] = data
                            else:
                                source_digests[relative] = (len(data), _sha256_bytes(data))
                    # tarfile stops at the tar end marker; drain gzip so CRC,
                    # compressed length and any concatenated/trailing bytes are checked.
                    while gz.read(65536):
                        pass
                if raw.read(1):
                    _fail("ARCHIVE_INVALID", "trailing bytes after compressed stream")
        except SourceKitError:
            raise
        except (OSError, EOFError, tarfile.TarError, ValueError, zlib.error) as exc:
            _fail("ARCHIVE_INVALID", f"cannot read source kit archive: {exc}")
        if seen != allowed_files | allowed_dirs:
            missing = sorted((allowed_files | allowed_dirs) - seen)
            _fail("ARCHIVE_INVALID", f"archive is missing required members: {missing[:3]}")
        if set(documents) != docs_allowed:
            _fail("ARCHIVE_INVALID", "archive is missing source kit documents")
        try:
            manifest = json.loads(documents["SOURCES.json"].decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            _fail("MANIFEST_INVALID", f"cannot parse SOURCES.json: {exc}")
        if not isinstance(manifest, dict):
            _fail("MANIFEST_INVALID", "SOURCES.json must be an object")
        version = manifest.get("version")
        commit = manifest.get("project_source", {}).get("commit") if isinstance(
            manifest.get("project_source"), dict) else None
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            _fail("MANIFEST_INVALID", "SOURCES.json version is invalid")
        if not isinstance(commit, str) or not _HEX40.fullmatch(commit):
            _fail("MANIFEST_INVALID", "SOURCES.json source commit is invalid")
        if expected_version is not None and version != expected_version:
            _fail("VERSION_MISMATCH", "SOURCES.json version differs from expected version")
        if expected_source_commit is not None and commit != expected_source_commit:
            _fail("SOURCE_COMMIT_MISMATCH", "SOURCES.json source commit differs from expected commit")
        expected_docs = {
            "README.txt": _render_readme(version, commit, pins),
            "SOURCES.json": _json_document(_render_manifest(version, commit, pins)),
        }
        for name, expected in expected_docs.items():
            if documents[name] != expected:
                _fail("KIT_MISMATCH", f"{name} differs from the pinned source-kit contract")
        for item in entries:
            actual = source_digests.get(item["path"])
            if actual != (item["size"], item["sha256"]):
                _fail("SOURCE_HASH_MISMATCH", f"source differs from pinned bytes: {item['path']}")
        # SHA256SUMS is rendered from the exact verified contracts, not archive claims.
        sums_lines = []
        for name, data in expected_docs.items():
            sums_lines.append(f"{_sha256_bytes(data)}  {name}")
        for item in entries:
            sums_lines.append(f"{item['sha256']}  {item['path']}")
        expected_sums = ("\n".join(sorted(sums_lines)) + "\n").encode("utf-8")
        if documents["SHA256SUMS"] != expected_sums:
            _fail("KIT_MISMATCH", "SHA256SUMS differs from the pinned source-kit contract")
        return {
            "success": True,
            "archive_name": archive.name,
            "archive_size": archive.stat().st_size,
            "archive_sha256": actual_digest,
            "version": version,
            "source_commit": commit,
            "sources": len(entries),
            "source_bytes": sum(item["size"] for item in entries),
            "review_status": "pending",
            "errors": [],
        }
    except SourceKitError as exc:
        return {"success": False, "errors": [{"code": exc.code, "message": str(exc)}]}
    except OSError as exc:
        return {"success": False, "errors": [{"code": "ARCHIVE_INVALID", "message": str(exc)}]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    build = sub.add_parser("build", help="verify local pinned inputs and write a backup kit")
    build.add_argument("--inputs-dir", required=True, type=Path)
    build.add_argument("--out-dir", required=True, type=Path)
    build.add_argument("--version", required=True)
    build.add_argument("--source-commit", required=True)
    check = sub.add_parser("check", help="read-only validation of a downloaded kit")
    check.add_argument("archive", type=Path)
    check.add_argument("--version")
    check.add_argument("--source-commit")
    check.add_argument("--sha256")
    args = parser.parse_args(argv)
    try:
        if args.action == "build":
            result = build_source_kit(inputs_dir=args.inputs_dir, out_dir=args.out_dir,
                                      version=args.version, source_commit=args.source_commit)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        result = check_source_kit(args.archive, expected_version=args.version,
                                  expected_source_commit=args.source_commit,
                                  expected_sha256=args.sha256)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["success"] else 1
    except SourceKitError as exc:
        print(json.dumps({"success": False, "errors": [{"code": exc.code, "message": str(exc)}]},
                         indent=2, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

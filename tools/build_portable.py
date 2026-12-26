#!/usr/bin/env python3
"""Assemble a deterministic Linux portable skill archive from pinned inputs.

The builder copies only an explicit skill allowlist and the fixed runtime,
installs the six locked wheels by safe zip extraction, builds the license
mirror, writes a manifest and runnable launcher, then creates a reproducible
tar.gz. It never downloads inputs, creates tags, or publishes releases.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import Any
import zipfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.portable_licenses import LicenseError, build_license_mirror, render_source_access, UPSTREAM_DIR
from tools.skill_version import require_skill_version


ROOT = Path(__file__).resolve().parents[1]
TARGETS_PATH = ROOT / "packaging/platforms/targets.json"
LOCKS_DIR = ROOT / "packaging/runtime/locks"
LAUNCHER_SOURCE = ROOT / "packaging/runtime/rtc.sh"
TOP = "report-to-crash-verify"
SKILL_ENTRIES = {
    "SKILL.md", "LICENSE", "NOTICE", "agents", "config",
    "references", "schemas", "scripts", "templates",
}
EXCLUDED_SCRIPTS = {"execution_jobs.py"}
ALLOWED_TARGETS = ("linux-arm64", "linux-x64")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
_LOCK_PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s]+)\s+--hash=sha256:([0-9a-f]{64})$"
)


class BuildError(RuntimeError):
    """Portable assembly failed closed; no partial archive is published."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(name: str) -> str:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise BuildError(f"unsafe relative path: {name!r}")
    path = Path(name)
    if ".." in path.parts or path.as_posix() in ("", "."):
        raise BuildError(f"unsafe relative path: {name!r}")
    return path.as_posix()


def _is_cache(name: str) -> bool:
    return name == "__pycache__" or name.endswith((".pyc", ".pyo"))


def _copy_tree(src: Path, dest: Path, *, rel_base: Path) -> list[str]:
    copied: list[str] = []
    for item in sorted(src.iterdir(), key=lambda p: p.name):
        if _is_cache(item.name):
            continue
        rel = item.relative_to(rel_base).as_posix()
        if item.is_symlink():
            raise BuildError(f"source contains a symlink: {rel}")
        target = dest / item.name
        if item.is_dir():
            target.mkdir(mode=0o755)
            os.chmod(target, 0o755)
            copied.extend(_copy_tree(item, target, rel_base=rel_base))
        elif item.is_file():
            if rel == "scripts/execution_jobs.py":
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
            os.chmod(target, 0o644)
            copied.append(rel)
        else:
            raise BuildError(f"source contains a special file: {rel}")
    return copied


def _stage_skill(source_root: Path, stage: Path) -> list[str]:
    skill_source = source_root / "skills/report-to-crash-verify"
    if not skill_source.is_dir():
        raise BuildError(f"skill source directory is missing: {skill_source}")
    actual = {p.name for p in skill_source.iterdir() if not _is_cache(p.name)}
    if actual != SKILL_ENTRIES:
        raise BuildError(
            "skill source entries differ from the allowed layout: "
            f"missing={sorted(SKILL_ENTRIES - actual)}, extra={sorted(actual - SKILL_ENTRIES)}"
        )
    copied: list[str] = []
    for entry in sorted(SKILL_ENTRIES):
        src = skill_source / entry
        dest = stage / entry
        if src.is_symlink():
            raise BuildError(f"skill entry is a symlink: {entry}")
        if entry == "scripts":
            dest.mkdir(mode=0o755)
            os.chmod(dest, 0o755)
            copied.extend(_copy_tree(src, dest, rel_base=skill_source))
        elif src.is_dir():
            dest.mkdir(mode=0o755)
            os.chmod(dest, 0o755)
            copied.extend(_copy_tree(src, dest, rel_base=skill_source))
        elif src.is_file():
            shutil.copy2(src, dest)
            os.chmod(dest, 0o644)
            copied.append(entry)
        else:
            raise BuildError(f"unsupported skill entry: {entry}")
    if "execution_jobs.py" in {Path(p).name for p in copied}:
        raise BuildError("controller-side execution_jobs.py must not enter the portable skill")
    return copied


def _extract_runtime(archive: Path, stage: Path, runtime: dict[str, Any]) -> None:
    if not archive.is_file():
        raise BuildError(f"runtime archive is missing: {archive}")
    raw = archive.read_bytes()
    if len(raw) != runtime.get("size") or _sha256(raw) != runtime.get("sha256"):
        raise BuildError("runtime archive size or sha256 differs from targets metadata")
    runtime_dir = stage / "runtime"
    runtime_dir.mkdir(mode=0o755)
    os.chmod(runtime_dir, 0o755)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            members = tar.getmembers()
            seen: set[str] = set()
            for member in members:
                name = _safe_relative(member.name)
                if name in seen:
                    raise BuildError(f"duplicate runtime archive member: {name}")
                seen.add(name)
                if member.issym():
                    resolved = posixpath.normpath(
                        posixpath.join(posixpath.dirname(name), member.linkname)
                    )
                    if member.linkname.startswith("/") or resolved == ".." or resolved.startswith("../"):
                        raise BuildError(f"unsafe symlink in runtime archive: {name}")
                if not (member.isdir() or member.isfile() or member.issym()):
                    raise BuildError(f"unsupported runtime archive member: {name}")
            name_to_member = {_safe_relative(m.name): m for m in members}
            for name in sorted(name_to_member):
                member = name_to_member[name]
                destination = runtime_dir / name
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                    os.chmod(destination, 0o755)
                elif member.issym():
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(member.linkname, destination)
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    stream = tar.extractfile(member)
                    if stream is None:
                        raise BuildError(f"cannot read runtime archive member: {name}")
                    with stream, destination.open("wb") as output:
                        shutil.copyfileobj(stream, output)
                    executable = bool(member.mode & 0o100)
                    os.chmod(destination, 0o755 if executable else 0o644)
    except (OSError, tarfile.TarError) as exc:
        raise BuildError(f"cannot extract runtime archive: {exc}") from exc
    python = runtime_dir / "python/bin/python3.14"
    if not python.is_file() or not os.access(python, os.X_OK):
        raise BuildError("bundled Python interpreter is missing or not executable after extraction")
    # Verify extracted symlinks cannot escape the runtime tree.
    root = runtime_dir.resolve()
    for base, dirs, files in os.walk(runtime_dir, followlinks=False):
        for name in dirs + files:
            path = Path(base) / name
            if path.is_symlink():
                target = (path.parent / os.readlink(path)).resolve()
                if not target.is_relative_to(root):
                    raise BuildError(f"runtime symlink escapes package: {path.relative_to(runtime_dir)}")


def _locked_wheels(lock_path: Path, wheels: list[dict[str, Any]]) -> None:
    expected = {
        re.sub(r"[-_.]+", "-", w["name"]).lower(): (
            w["version"], w["sha256"], w
        )
        for w in wheels
    }
    actual: dict[str, tuple[str, str]] = {}
    try:
        lines = lock_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise BuildError(f"cannot read lock file: {exc}") from exc
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _LOCK_PIN.fullmatch(line)
        if match is None:
            raise BuildError(f"lock contains an unhashed or malformed requirement: {raw}")
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        if name in actual:
            raise BuildError(f"duplicate package in lock: {name}")
        actual[name] = (match.group(2), match.group(3))
    if set(actual) != set(expected):
        raise BuildError("lock package set differs from the locked target wheels")
    for name, (version, digest) in actual.items():
        exp_version, exp_digest, _wheel = expected[name]
        if (version, digest) != (exp_version, exp_digest):
            raise BuildError(f"lock pin differs from target metadata for {name}")


def _install_wheels(wheels_dir: Path, wheels: list[dict[str, Any]], stage: Path) -> list[str]:
    site = stage / "runtime/python/lib/python3.14/site-packages"
    site.mkdir(parents=True, exist_ok=True)
    installed: list[str] = []
    for wheel in sorted(wheels, key=lambda w: w["filename"]):
        filename = wheel["filename"]
        if filename != Path(filename).name or not filename.endswith(".whl") or "\\" in filename:
            raise BuildError(f"unsafe wheel filename: {filename}")
        path = wheels_dir / filename
        if not path.is_file():
            raise BuildError(f"locked wheel is missing: {filename}")
        payload = path.read_bytes()
        if len(payload) != wheel["size"] or _sha256(payload) != wheel["sha256"]:
            raise BuildError(f"wheel size or sha256 differs from targets metadata: {filename}")
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                for info in archive.infolist():
                    member = _safe_relative(info.filename)
                    if info.is_dir():
                        continue
                    if member.startswith(".data/") or "/.data/" in member:
                        raise BuildError(f"wheel .data scripts are unsupported: {filename}")
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == stat.S_IFLNK:
                        raise BuildError(f"wheel contains a symlink: {filename}:{member}")
                    destination = site / member
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(archive.read(info))
                    file_mode = 0o755 if member.endswith((".so", ".so.1")) else 0o644
                    os.chmod(destination, file_mode)
                    installed.append(member)
        except (OSError, zipfile.BadZipFile, KeyError, RuntimeError) as exc:
            raise BuildError(f"cannot install wheel {filename}: {exc}") from exc
    return installed


def _marker_members(stage: Path) -> list[dict[str, Any]]:
    members: list[dict[str, Any]] = []
    for base, dirs, files in os.walk(stage, followlinks=False):
        dirs.sort()
        files.sort()
        for name in sorted(dirs + files):
            path = Path(base) / name
            rel = path.relative_to(stage).as_posix()
            if rel == "portable.json":
                continue
            if path.is_symlink():
                members.append({
                    "path": rel,
                    "type": "symlink",
                    "target": os.readlink(path),
                })
            elif path.is_file():
                mode = stat.S_IMODE(path.stat().st_mode)
                members.append({
                    "path": rel,
                    "type": "file",
                    "size": path.stat().st_size,
                    "mode": f"{mode:04o}",
                    "sha256": _sha256_file(path),
                })
    members.sort(key=lambda item: item["path"])
    return members


def _verify_archive(archive: Path, top: str, expected_members: list[dict[str, Any]]) -> int:
    expected = {m["path"]: m for m in expected_members}
    seen: set[str] = set()
    roots: set[str] = set()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            name = member.name.rstrip("/")
            parts = Path(name).parts
            if not parts or parts[0] != top or ".." in parts or name.startswith("/"):
                raise BuildError(f"archive member outside the single top-level directory: {member.name}")
            roots.add(parts[0])
            if len(parts) == 1:
                if not member.isdir():
                    raise BuildError("archive top-level entry must be a directory")
                continue
            rel = Path(*parts[1:]).as_posix()
            _safe_relative(rel)
            if member.isdir():
                if not any(candidate.startswith(rel + "/") for candidate in expected):
                    raise BuildError(f"unexpected directory not implied by manifest: {rel}")
                continue
            if rel in seen:
                raise BuildError(f"duplicate archive member: {rel}")
            seen.add(rel)
            if rel == "portable.json":
                continue
            spec = expected.get(rel)
            if spec is None:
                raise BuildError(f"unexpected archive member not in manifest: {rel}")
            if spec["type"] == "symlink":
                if not member.issym() or member.linkname != spec["target"]:
                    raise BuildError(f"archive symlink mismatch: {rel}")
            elif spec["type"] == "file":
                if not member.isfile() or member.size != spec["size"]:
                    raise BuildError(f"archive file type/size mismatch: {rel}")
                stream = tar.extractfile(member)
                data = stream.read() if stream is not None else b""
                if _sha256(data) != spec["sha256"]:
                    raise BuildError(f"archive file hash mismatch: {rel}")
    if roots != {top}:
        raise BuildError(f"archive must contain only the top-level directory {top}")
    # portable.json is a required member outside its own member list.
    with tarfile.open(archive, "r:gz") as tar:
        try:
            marker_data = tar.extractfile(f"{top}/portable.json").read()
        except (KeyError, AttributeError) as exc:
            raise BuildError("archive is missing portable.json") from exc
    marker = json.loads(marker_data.decode("utf-8"))
    if marker.get("members") != expected_members:
        raise BuildError("portable.json member list does not match archive contents")
    return len(seen)


def _write_deterministic_archive(stage_root: Path, archive_path: Path) -> None:
    root_mode = stat.S_IMODE(stage_root.stat().st_mode)
    entries: list[tuple[str, Path]] = []
    for base, dirs, files in os.walk(stage_root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            path = Path(base) / name
            rel = path.relative_to(stage_root).as_posix()
            entries.append((rel, path))
    entries.sort(key=lambda item: item[0])
    raw = archive_path.open("wb")
    try:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                root_info = tarfile.TarInfo(TOP)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = root_mode
                root_info.mtime = 0
                root_info.uid = root_info.gid = 0
                root_info.uname = root_info.gname = ""
                tar.addfile(root_info)
                for rel, path in entries:
                    info = tar.gettarinfo(str(path), arcname=f"{TOP}/{rel}")
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    if path.is_symlink():
                        if info.issym():
                            tar.addfile(info)
                        else:
                            raise BuildError(f"cannot archive symlink: {rel}")
                    elif path.is_dir():
                        info.type = tarfile.DIRTYPE
                        info.mode = stat.S_IMODE(path.stat().st_mode)
                        tar.addfile(info)
                    elif path.is_file():
                        info.mode = stat.S_IMODE(path.stat().st_mode)
                        with path.open("rb") as stream:
                            tar.addfile(info, stream)
                    else:
                        raise BuildError(f"cannot archive special file: {rel}")
    finally:
        raw.close()


def _load_target(targets_path: Path, target_id: str) -> dict[str, Any]:
    try:
        document = json.loads(targets_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BuildError(f"cannot read targets metadata: {exc}") from exc
    if document.get("product") != "report-to-crash-verify":
        raise BuildError("unexpected targets document product")
    by_id = {item.get("id"): item for item in document.get("targets", []) if isinstance(item, dict)}
    if set(by_id) != set(ALLOWED_TARGETS):
        raise BuildError("targets metadata must contain exactly the Linux ARM64/x64 targets")
    if target_id not in by_id:
        raise BuildError(f"target is not in the supported Linux-only set: {target_id}")
    target = by_id[target_id]
    if target.get("os") != "linux" or target.get("arch") not in ("arm64", "x64"):
        raise BuildError("target is not Linux ARM64/x64")
    if target.get("minimum_glibc") != "2.28":
        raise BuildError("target support floor must be glibc 2.28")
    return target


def build_portable(
    *,
    source_root: Path = ROOT,
    target_id: str,
    runtime_archive: Path,
    wheels_dir: Path,
    out_dir: Path,
    version: str,
    source_commit: str,
    source_clean: bool,
    targets_path: Path = TARGETS_PATH,
    lock_path: Path | None = None,
    upstream_dir: Path = UPSTREAM_DIR,
    keep_stage: bool = False,
) -> dict[str, Any]:
    if target_id not in ALLOWED_TARGETS:
        raise BuildError(f"unsupported portable target: {target_id}")
    if not _VERSION.fullmatch(version):
        raise BuildError(f"invalid product version: {version}")
    if not _HEX40.fullmatch(source_commit):
        raise BuildError("source_commit must be a 40-character lowercase git sha")
    try:
        source_access = render_source_access(version=version, target=target_id,
                                             source_commit=source_commit, source_clean=source_clean)
    except (LicenseError, OSError) as exc:
        raise BuildError(f"cannot include source access information: {exc}") from exc
    target = _load_target(Path(targets_path), target_id)
    wheels = target.get("wheels", [])
    if not isinstance(wheels, list) or len(wheels) != 6:
        raise BuildError("target must list six locked wheels")
    lock = Path(lock_path) if lock_path is not None else LOCKS_DIR / f"{target_id}.txt"
    _locked_wheels(lock, wheels)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_name = f"rtc-{version}-{target_id}.tar.gz"
    archive_path = out_dir / archive_name
    sidecar_path = out_dir / (archive_name + ".sha256")
    if archive_path.exists() or sidecar_path.exists():
        raise BuildError("output archive already exists; refusing to overwrite")
    stage_dir = out_dir / ".stage"
    if stage_dir.exists():
        raise BuildError("output .stage directory already exists; use a fresh out_dir")
    stage_root = stage_dir / TOP
    stage_root.mkdir(parents=True)
    os.chmod(stage_root, 0o755)
    partial = out_dir / f".{archive_name}.tmp"
    try:
        _stage_skill(Path(source_root), stage_root)
        try:
            require_skill_version(stage_root, version)
        except ValueError as exc:
            raise BuildError(str(exc)) from exc
        _extract_runtime(Path(runtime_archive), stage_root, target["runtime"])
        _install_wheels(Path(wheels_dir), wheels, stage_root)
        license_result = build_license_mirror(
            target=target,
            runtime_archive=Path(runtime_archive),
            wheels_dir=Path(wheels_dir),
            destination=stage_root,
            upstream_dir=Path(upstream_dir),
        )
        notice_path = stage_root / "THIRD_PARTY_NOTICES"
        notice_path.write_bytes((license_result["notice"] + source_access).encode("utf-8"))
        os.chmod(notice_path, 0o644)
        version_path = stage_root / "VERSION"
        version_path.write_text(version + "\n", encoding="utf-8")
        os.chmod(version_path, 0o644)
        launcher = stage_root / "bin/rtc"
        launcher.parent.mkdir(mode=0o755)
        os.chmod(launcher.parent, 0o755)
        shutil.copyfile(Path(LAUNCHER_SOURCE), launcher)
        os.chmod(launcher, 0o755)
        members = _marker_members(stage_root)
        marker = {
            "schema_version": 1,
            "product": "report-to-crash-verify",
            "version": version,
            "target": target_id,
            "os": "linux",
            "arch": target["arch"],
            "python": {
                "version": "3.14.11",
                "executable": "runtime/python/bin/python3.14",
            },
            "runtime": {
                "asset": target["runtime"]["asset"],
                "size": target["runtime"]["size"],
                "sha256": target["runtime"]["sha256"],
                "minimum_glibc": "2.28",
            },
            "source_commit": source_commit,
            "source_clean": bool(source_clean),
            "license_index": {
                "path": "licenses/INDEX.json",
                "sha256": _sha256_file(stage_root / "licenses/INDEX.json"),
                "files": license_result["totals"]["license_or_attribution_files"],
                "bytes": license_result["totals"]["bytes"],
            },
            "third_party_notices": {
                "path": "THIRD_PARTY_NOTICES",
                "sha256": _sha256_file(notice_path),
            },
            "members": members,
        }
        marker_path = stage_root / "portable.json"
        marker_path.write_text(
            json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(marker_path, 0o644)
        _write_deterministic_archive(stage_root, partial)
        member_count = _verify_archive(partial, TOP, members)
        archive_digest = _sha256_file(partial)
        os.replace(partial, archive_path)
        sidecar_path.write_text(f"{archive_digest}  {archive_name}\n", encoding="utf-8")
        os.chmod(sidecar_path, 0o644)
        result = {
            "success": True,
            "archive": str(archive_path),
            "sidecar": str(sidecar_path),
            "archive_name": archive_name,
            "sha256": archive_digest,
            "size": archive_path.stat().st_size,
            "target": target_id,
            "version": version,
            "source_commit": source_commit,
            "source_clean": bool(source_clean),
            "members": member_count,
            "license_entries": license_result["totals"]["license_or_attribution_files"],
            "license_bytes": license_result["totals"]["bytes"],
            "stage": str(stage_root) if keep_stage else None,
        }
        if not keep_stage:
            shutil.rmtree(stage_dir)
        return result
    except Exception:
        for path in (partial, archive_path, sidecar_path):
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
        if not keep_stage:
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=ALLOWED_TARGETS)
    parser.add_argument("--runtime-archive", required=True, type=Path)
    parser.add_argument("--wheels-dir", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--targets-path", type=Path, default=TARGETS_PATH)
    parser.add_argument("--lock-path", type=Path)
    parser.add_argument("--upstream-dir", type=Path, default=UPSTREAM_DIR)
    parser.add_argument("--source-clean", action="store_true")
    parser.add_argument("--keep-stage", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = build_portable(
            source_root=args.source_root, target_id=args.target,
            runtime_archive=args.runtime_archive, wheels_dir=args.wheels_dir,
            out_dir=args.out_dir, version=args.version,
            source_commit=args.source_commit, source_clean=args.source_clean,
            targets_path=args.targets_path, lock_path=args.lock_path,
            upstream_dir=args.upstream_dir, keep_stage=args.keep_stage,
        )
    except (BuildError, LicenseError, OSError) as exc:
        print(json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build and verify the portable skill's third-party license mirror.

This module performs deterministic packaging checks only. It is not legal
advice; the generated notice preserves the engineering review limitations in
``docs/portable-licensing-v0.5.md``.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import tarfile
from typing import Any
from urllib.parse import quote
import zipfile


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_DIR = (
    ROOT / "packaging/third-party/python-build-standalone/20261215"
)
UPSTREAM_REPOSITORY = "astral-sh/python-build-standalone"
UPSTREAM_TAG = "20261215"
UPSTREAM_COMMIT = "e71e6429170678ded6b7c5033cb9a71254df6260"
PYTHON_MM = "3.14"
PIP_NAME = "pip-26.3.1"
SOURCE_ACCESS_SHA256 = "92e85e0793ba9ec35c99bfb663167748d66cf8c0dcebaa1b4ad4a230475fc8cc"
LICENSE_NAME = re.compile(
    r"^(?:LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|PATENTS|UNLICENSE|AUTHORS?)"
    r"(?:[._-].*)?$",
    re.IGNORECASE,
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_COUNTS = {
    "upstream": 25,
    "stdlib": 1,
    "pip_dist_info": 22,
    "pip_in_place": 20,
    "wheel": 6,
    "mirror": 54,
}


class LicenseError(RuntimeError):
    """A pinned input or generated license artifact is missing or inconsistent."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_member(name: str) -> str:
    path = Path(name)
    if not name or name.startswith("/") or "\\" in name or ".." in path.parts:
        raise LicenseError(f"unsafe archive or mirror path: {name!r}")
    return path.as_posix()


def _load_upstream(upstream_dir: Path) -> list[dict[str, Any]]:
    manifest_path = upstream_dir / "manifest.json"
    licenses_dir = upstream_dir / "licenses"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LicenseError(f"cannot read fixed upstream manifest: {exc}") from exc
    if manifest.get("commit") != UPSTREAM_COMMIT or manifest.get("release_tag") != UPSTREAM_TAG:
        raise LicenseError("upstream license manifest does not match the pinned commit/tag")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list) or len(raw_files) != EXPECTED_COUNTS["upstream"]:
        raise LicenseError("upstream manifest must list exactly 25 license texts")
    if not licenses_dir.is_dir():
        raise LicenseError("upstream license directory is missing")
    actual = {p.name for p in licenses_dir.iterdir() if p.is_file()}
    if any(p.is_symlink() or p.is_dir() for p in licenses_dir.iterdir()):
        raise LicenseError("upstream license directory may only contain plain files")
    expected: set[str] = set()
    entries: list[dict[str, Any]] = []
    for item in raw_files:
        if not isinstance(item, dict):
            raise LicenseError("invalid upstream manifest entry")
        name = item.get("path")
        if not isinstance(name, str) or name != Path(name).name or name in expected:
            raise LicenseError(f"unsafe or duplicate upstream license name: {name!r}")
        if not LICENSE_NAME.match(name):
            raise LicenseError(f"upstream manifest contains a non-license filename: {name!r}")
        expected.add(name)
        data = (licenses_dir / name).read_bytes()
        if len(data) != item.get("size") or _sha256(data) != item.get("sha256"):
            raise LicenseError(f"upstream license text failed verification: {name}")
        entries.append({
            "category": "runtime-provider-component-license",
            "component": name,
            "mirror_path": f"licenses/python-build-standalone/{name}",
            "sha256": _sha256(data),
            "size": len(data),
            "source": "fixed upstream commit; not present in install_only archive",
            "source_path": name,
            "source_url": (
                f"https://github.com/{UPSTREAM_REPOSITORY}/blob/{UPSTREAM_COMMIT}/"
                + quote(name)
            ),
            "_data": data,
        })
    if expected != actual:
        raise LicenseError(
            "upstream license directory differs from manifest: "
            f"missing={sorted(expected - actual)}, extra={sorted(actual - expected)}"
        )
    return entries


def _read_runtime(
    archive: Path,
    runtime: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not archive.is_file():
        raise LicenseError(f"runtime archive is missing: {archive}")
    payload = archive.read_bytes()
    if len(payload) != runtime.get("size") or _sha256(payload) != runtime.get("sha256"):
        raise LicenseError("runtime archive size or sha256 differs from targets metadata")
    stdlib_rel = f"python/lib/python{PYTHON_MM}/LICENSE.txt"
    dist_rel = (
        f"python/lib/python{PYTHON_MM}/site-packages/"
        f"{PIP_NAME}.dist-info/licenses"
    )
    in_place_rel = f"python/lib/python{PYTHON_MM}/site-packages/pip/_vendor"
    stdlib_data: bytes | None = None
    pip_files: dict[str, bytes] = {}
    in_place: dict[str, bytes] = {}
    license_paths: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                name = _safe_member(member.name)
                basename = name.rsplit("/", 1)[-1]
                if not LICENSE_NAME.match(basename):
                    continue
                license_paths.append(name)
                stream = tar.extractfile(member)
                if stream is None:
                    raise LicenseError(f"cannot read runtime license member: {name}")
                data = stream.read()
                if name == stdlib_rel:
                    stdlib_data = data
                elif name.startswith(dist_rel + "/"):
                    pip_files[name[len(dist_rel) + 1:]] = data
                elif name.startswith(in_place_rel + "/"):
                    in_place[name[len(in_place_rel) + 1:]] = data
                else:
                    raise LicenseError(f"unexpected license-like file in runtime archive: {name}")
    except (OSError, tarfile.TarError) as exc:
        raise LicenseError(f"cannot read runtime archive: {exc}") from exc
    if stdlib_data is None:
        raise LicenseError(f"runtime archive is missing {stdlib_rel}")
    if len(pip_files) != EXPECTED_COUNTS["pip_dist_info"]:
        raise LicenseError(
            f"runtime pip dist-info must contain 22 license/attribution files, found {len(pip_files)}"
        )
    if len(in_place) != EXPECTED_COUNTS["pip_in_place"]:
        raise LicenseError(
            f"runtime pip vendor tree must contain 20 license files, found {len(in_place)}"
        )
    if len(license_paths) != 43:
        raise LicenseError(f"runtime archive must contain 43 license-like files, found {len(license_paths)}")
    for name in ("LICENSE.txt", "AUTHORS.txt"):
        if name not in pip_files:
            raise LicenseError(f"runtime pip dist-info is missing {name}")
    in_place_duplicates: list[dict[str, Any]] = []
    for relative, data in sorted(in_place.items()):
        canonical_rel = "src/pip/_vendor/" + relative
        canonical = pip_files.get(canonical_rel)
        if canonical is None or canonical != data:
            raise LicenseError(
                f"in-place pip license does not match canonical dist-info copy: {relative}"
            )
        in_place_duplicates.append({
            "source_path": f"{in_place_rel}/{relative}",
            "mapped_to": f"licenses/runtime/pip/{canonical_rel}",
            "sha256": _sha256(data),
            "size": len(data),
        })
    entries: list[dict[str, Any]] = [{
        "category": "cpython-stdlib-license",
        "component": "CPython stdlib LICENSE.txt",
        "mirror_path": "licenses/runtime/cpython/LICENSE.txt",
        "sha256": _sha256(stdlib_data),
        "size": len(stdlib_data),
        "source": "install_only archive",
        "source_path": stdlib_rel,
        "_data": stdlib_data,
    }]
    for relative, data in sorted(pip_files.items()):
        entries.append({
            "category": "pip-license-or-attribution",
            "component": f"pip {PIP_NAME.removeprefix('pip-')}: {relative}",
            "mirror_path": f"licenses/runtime/pip/{relative}",
            "sha256": _sha256(data),
            "size": len(data),
            "source": "install_only archive (pip dist-info licenses)",
            "source_path": f"{dist_rel}/{relative}",
            "_data": data,
        })
    return entries, in_place_duplicates


def _read_wheels(
    wheels_dir: Path, target: dict[str, Any]
) -> list[dict[str, Any]]:
    wheels = target.get("wheels")
    if not isinstance(wheels, list) or len(wheels) != EXPECTED_COUNTS["wheel"]:
        raise LicenseError("target metadata must list exactly six locked wheels")
    seen: set[str] = set()
    entries: list[dict[str, Any]] = []
    for wheel in wheels:
        name = wheel.get("name")
        filename = wheel.get("filename")
        if not isinstance(name, str) or not isinstance(filename, str) or filename in seen:
            raise LicenseError("duplicate or invalid wheel metadata")
        seen.add(filename)
        path = wheels_dir / filename
        if path.parent != wheels_dir or not path.is_file():
            raise LicenseError(f"locked wheel is missing: {filename}")
        payload = path.read_bytes()
        if len(payload) != wheel.get("size") or _sha256(payload) != wheel.get("sha256"):
            raise LicenseError(f"wheel size or sha256 differs from targets metadata: {filename}")
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                license_dir_members = []
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    member = _safe_member(info.filename)
                    if ".dist-info/licenses/" in member:
                        license_dir_members.append(member)
        except (OSError, zipfile.BadZipFile, KeyError) as exc:
            raise LicenseError(f"cannot read wheel {filename}: {exc}") from exc
        if len(license_dir_members) != 1:
            raise LicenseError(
                f"wheel must contain exactly one dist-info license text: {filename}"
            )
        member = license_dir_members[0]
        if not LICENSE_NAME.match(member.rsplit("/", 1)[-1]):
            raise LicenseError(f"wheel dist-info licenses entry is not a license text: {member}")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            data = archive.read(member)
        dist_info = wheel.get("version")
        if not isinstance(dist_info, str) or not member.startswith(f"{name.replace('-', '_')}-"):
            # Distribution directory names normalize hyphens to underscores.
            normalized = name.replace("-", "_")
            if not member.startswith(normalized + "-"):
                raise LicenseError(f"wheel license is outside its own dist-info: {member}")
        entries.append({
            "category": "python-package-license",
            "component": f"{name} {wheel.get('version')}",
            "license_expression": wheel.get("license", "MIT"),
            "mirror_path": f"licenses/runtime/python-packages/{member}",
            "sha256": _sha256(data),
            "size": len(data),
            "source": "wheel dist-info (installed under runtime site-packages)",
            "source_path": member,
            "wheel_filename": filename,
            "_data": data,
        })
    return entries


def render_source_access(*, version: str, target: str, source_commit: str, source_clean: bool) -> str:
    """Bind the offline source guide to this build, never to a previous RC."""
    guide = (ROOT / 'docs/portable-source-access-v0.5.md').read_bytes()
    if _sha256(guide) != SOURCE_ACCESS_SHA256:
        raise LicenseError('source access guide differs from the pinned text')
    state = 'clean' if source_clean else 'dirty; local changes are not represented'
    return (
        '\n5. Source access\n'
        f'RTC {version} ({target})\n'
        f'Skill, launcher and build scripts ({state}):\n'
        f'https://github.com/kwins666/ReportToCrashVerify/tree/{source_commit}\n\n'
        + guide.decode('utf-8')
    )


def render_notices(index: dict[str, Any]) -> str:
    """Render a deterministic human-readable notice from the verified index."""
    entries = index["entries"]
    upstream = [e for e in entries if e["category"] == "runtime-provider-component-license"]
    packages = [e for e in entries if e["category"] == "python-package-license"]
    pip_texts = [e for e in entries if e["category"] == "pip-license-or-attribution"]
    lines = [
        "REPORT-TO-CRASH-VERIFY THIRD-PARTY NOTICES",
        "==========================================",
        "",
        "This portable skill bundles third-party software and license/attribution",
        "texts. The project's own LICENSE (Apache-2.0) and NOTICE remain separate",
        "and are not replaced by this file.",
        "",
        "This is an engineering inventory and packaging notice, not legal advice",
        "or a legal compliance certification. Review the noted limitations before",
        "public distribution, especially Berkeley DB source-availability terms,",
        "MPL-2.0 scope, and the two distinct CPython license texts.",
        "",
        f"Target: {index['target']}",
        f"Bundled Python: {index['python_version']} (fixed install_only archive)",
        f"Runtime provider: {UPSTREAM_REPOSITORY} release {UPSTREAM_TAG}",
        f"Pinned upstream commit: {UPSTREAM_COMMIT}",
        "",
        "Full texts are under licenses/ in this package; the machine-readable",
        "map is licenses/INDEX.json. Runtime in-place license files are retained",
        "in runtime/ as shipped/installed; pip/_vendor in-place copies map to the",
        "canonical dist-info texts recorded in INDEX.json.",
        "",
        f"1. Runtime provider component licenses ({len(upstream)} files)",
        "The install_only runtime archive does not include these upstream root",
        "component texts; they are mirrored from the pinned upstream commit.",
    ]
    for item in upstream:
        lines.append(f"  - {item['source_path']} -> {item['mirror_path']}")
    lines += [
        "",
        f"2. CPython stdlib license ({1 if any(e['category'] == 'cpython-stdlib-license' for e in entries) else 0} file)",
        "  - licenses/runtime/cpython/LICENSE.txt",
        "",
        f"3. pip and vendored license/attribution texts ({len(pip_texts)} files)",
        f"  - canonical dist-info texts: licenses/runtime/pip/",
        f"  - in-place pip/_vendor copies mapped without duplication: "
        f"{len(index['in_place_duplicates'])}",
        "",
        f"4. Bundled Python packages and declared license metadata ({len(packages)} files)",
    ]
    for item in packages:
        lines.append(
            f"  - {item['component']} [{item.get('license_expression', 'unknown')}] -> {item['mirror_path']}"
        )
    total_bytes = sum(e["size"] for e in entries)
    unique_hashes = len({e["sha256"] for e in entries})
    lines += [
        "",
        f"Mirror total: {len(entries)} files / {total_bytes} bytes; "
        f"{unique_hashes} unique content hashes.",
        "The package also retains original in-runtime license files; no license",
        "text is removed from the frozen runtime.",
        "",
        "Known review items (not legal conclusions):",
        "  - Berkeley DB license text includes source-code availability terms.",
        "  - MPL-2.0 applies to the upstream provider repository root license;",
        "    its exact scope for these runtime binaries requires review.",
        "  - CPython stdlib LICENSE.txt and upstream LICENSE.cpython.txt differ;",
        "    both are retained.",
        "  - If pip or bundled packages change, or pip is later removed, this",
        "    mirror and index must be regenerated and reviewed.",
        "",
    ]
    return "\n".join(lines)


def build_license_mirror(
    *,
    target: dict[str, Any],
    runtime_archive: Path,
    wheels_dir: Path,
    destination: Path,
    upstream_dir: Path = UPSTREAM_DIR,
) -> dict[str, Any]:
    """Verify inputs, write ``licenses/`` mirror + INDEX.json, and return summary."""
    if not isinstance(target, dict) or target.get("os") != "linux":
        raise LicenseError("portable license generation supports Linux targets only")
    if target.get("id") not in ("linux-arm64", "linux-x64"):
        raise LicenseError("unsupported target for portable license generation")
    runtime = target.get("runtime")
    if not isinstance(runtime, dict):
        raise LicenseError("target runtime metadata is missing")
    # Verify runtime asset name matches this target before trusting its digest.
    expected_asset = (
        f"cpython-3.14.11+{UPSTREAM_TAG}-{target.get('triple')}-install_only.tar.gz"
    )
    if runtime.get("asset") != expected_asset:
        raise LicenseError("runtime asset name does not match the target triple")
    if not _HEX64.fullmatch(str(runtime.get("sha256", ""))) or not isinstance(
        runtime.get("size"), int
    ):
        raise LicenseError("invalid runtime digest metadata")
    root = Path(destination)
    licenses_root = root / "licenses"
    if licenses_root.exists():
        raise LicenseError("destination licenses/ already exists; refusing to overwrite")
    upstream_entries = _load_upstream(Path(upstream_dir))
    runtime_entries, duplicates = _read_runtime(Path(runtime_archive), runtime)
    wheel_entries = _read_wheels(Path(wheels_dir), target)
    entries = upstream_entries + runtime_entries + wheel_entries
    if len(entries) != EXPECTED_COUNTS["mirror"]:
        raise LicenseError(
            f"license mirror must contain 54 entries, found {len(entries)}"
        )
    mirrors = [e["mirror_path"] for e in entries]
    if len(set(mirrors)) != len(mirrors):
        raise LicenseError("duplicate mirror paths in license index")
    for entry in entries:
        _safe_member(entry["mirror_path"])
        if not entry["mirror_path"].startswith("licenses/"):
            raise LicenseError("license mirror path must begin with licenses/")
    entries.sort(key=lambda item: item["mirror_path"])
    index = {
        "schema_version": 1,
        "product": "report-to-crash-verify",
        "target": target["id"],
        "python_version": "3.14.11",
        "upstream": {
            "repository": UPSTREAM_REPOSITORY,
            "release_tag": UPSTREAM_TAG,
            "commit": UPSTREAM_COMMIT,
            "repository_license": "MPL-2.0",
        },
        "entries": [{k: v for k, v in entry.items() if k != "_data"} for entry in entries],
        "in_place_duplicates": duplicates,
        "totals": {
            "license_or_attribution_files": len(entries),
            "unique_content_hashes": len({e["sha256"] for e in entries}),
            "bytes": sum(e["size"] for e in entries),
        },
        "notice_file": "THIRD_PARTY_NOTICES",
        "limitations": [
            "Engineering inventory only; not legal advice or a compliance guarantee.",
            "Berkeley DB source availability and MPL-2.0 scope need owner/legal review.",
            "Regenerate and review after runtime/package changes or pip removal.",
        ],
    }
    licenses_root.mkdir(parents=True)
    try:
        for entry in entries:
            path = root / entry["mirror_path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(entry["_data"])
            if _sha256_file(path) != entry["sha256"] or path.stat().st_size != entry["size"]:
                raise LicenseError(f"mirrored license failed readback: {entry['mirror_path']}")
        (licenses_root / "INDEX.json").write_text(
            json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except Exception:
        shutil.rmtree(licenses_root, ignore_errors=True)
        raise
    return {
        "entries": index["entries"],
        "in_place_duplicates": duplicates,
        "totals": index["totals"],
        "notice": render_notices(index),
        "index": index,
    }

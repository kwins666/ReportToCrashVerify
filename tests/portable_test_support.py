"""Shared synthetic inputs for portable builder and launcher tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import sys

from test_portable_licenses import _fixture, _make_tar, _runtime_files


ROOT = Path(__file__).resolve().parents[1]


def make_fixture(root: Path, *, add_cache: bool = False) -> dict:
    base = _fixture(root)
    target = base["target"]
    target["arch"] = "x64"
    target["minimum_glibc"] = "2.28"
    runtime_archive = base["runtime_archive"]
    files = _runtime_files()
    files["python/bin/python3.14"] = (
        "#!/bin/sh\n"
        f"exec {shlex.quote(sys.executable)} \"$@\"\n"
    ).encode("utf-8")
    size, digest = _make_tar(runtime_archive, files)
    target["runtime"]["size"] = size
    target["runtime"]["sha256"] = digest
    targets_path = root / "targets.json"
    targets_path.write_text(json.dumps({
        "schema_version": 1,
        "product": "report-to-crash-verify",
        "targets": [target, {"id": "linux-arm64"}],
    }), encoding="utf-8")
    lock_path = root / "lock.txt"
    lock_path.write_text(
        "# synthetic test lock\n"
        + "".join(
            f"{wheel['name']}=={wheel['version']} --hash=sha256:{wheel['sha256']}\n"
            for wheel in target["wheels"]
        ),
        encoding="utf-8",
    )
    source_root = root / "source"
    source_skill = source_root / "skills/report-to-crash-verify"
    shutil.copytree(
        ROOT / "skills/report-to-crash-verify",
        source_skill,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    if add_cache:
        cache_dir = source_skill / "scripts/__pycache__"
        cache_dir.mkdir()
        (cache_dir / "ignored.cpython-314.pyc").write_bytes(b"cache")
        (source_skill / "templates/ignored.pyc").write_bytes(b"cache")
    return {
        **base,
        "targets_path": targets_path,
        "lock_path": lock_path,
        "source_root": source_root,
    }


def build_kwargs(fixture: dict, out_dir: Path, **extra) -> dict:
    return {
        "source_root": fixture["source_root"],
        "target_id": "linux-x64",
        "runtime_archive": fixture["runtime_archive"],
        "wheels_dir": fixture["wheels_dir"],
        "out_dir": out_dir,
        "version": "0.5.0-rc.1",
        "source_commit": "a" * 40,
        "source_clean": True,
        "targets_path": fixture["targets_path"],
        "lock_path": fixture["lock_path"],
        "upstream_dir": fixture["upstream_dir"],
        **extra,
    }


def host_target() -> str:
    system = {"darwin": "darwin", "linux": "linux"}.get(
        sys.platform.split("-")[0], sys.platform.split("-")[0]
    )
    import platform
    machine = platform.machine().lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(
        machine, machine
    )
    return f"{system}-{arch}"

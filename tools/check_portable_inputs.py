#!/usr/bin/env python3
"""Validate portable runtime inputs before any assembly or execution.

This is a stdlib-only contract validator.  It checks the pinned runtime
metadata, the complete per-target wheel closure, hashes, wheel tags, licence
metadata, and the matching pip ``--require-hashes`` lock files.  It does not
download artifacts, resolve versions, verify native execution, or replace the
release/signing checks described in docs/portable-feasibility-v0.5.md.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import posixpath
import re
import sys
from typing import Any
from urllib.parse import quote, unquote, urlsplit


TARGET_IDS = ("darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64")
_PLATFORM = {
    "darwin-arm64": ("darwin", "arm64", "aarch64-apple-darwin"),
    "darwin-x64": ("darwin", "x64", "x86_64-apple-darwin"),
    "linux-arm64": ("linux", "arm64", "aarch64-unknown-linux-gnu"),
    "linux-x64": ("linux", "x64", "x86_64-unknown-linux-gnu"),
}
EXPECTED_PYTHON = {"implementation": "cp", "version": "3.14.11", "abi": "cp314"}
EXPECTED_DIRECT = {"jsonschema": "4.26.0", "pyyaml": "6.0.5"}
EXPECTED_PACKAGES = {
    "attrs": "26.1.0",
    "jsonschema": "4.26.0",
    "jsonschema-specifications": "2025.9.1",
    "pyyaml": "6.0.5",
    "referencing": "0.37.0",
    "rpds-py": "2026.9.1",
}
EXPECTED_RUNTIME_SOURCE = {
    "project": "astral-sh/python-build-standalone",
    "repository_url": "https://github.com/astral-sh/python-build-standalone",
    "release_tag": "20261215",
    "release_url": "https://github.com/astral-sh/python-build-standalone/releases/tag/20261215",
    "commit": "e71e6429170678ded6b7c5033cb9a71254df6260",
    "immutable": True,
    "repository_license": "MPL-2.0",
}
EXPECTED_RUNTIME_ASSETS = {
    "darwin-arm64": {
        "asset": "cpython-3.14.11+20261215-aarch64-apple-darwin-install_only.tar.gz",
        "size": 24283713,
        "sha256": "1484d8e95022ead98930a7adb668a33f318c23e99ac148b416d8b9c31f37fcd9",
    },
    "darwin-x64": {
        "asset": "cpython-3.14.11+20261215-x86_64-apple-darwin-install_only.tar.gz",
        "size": 24174851,
        "sha256": "addf05290dabf0e21a07d7e623529e5beda6df65d1e7b8d3118a04e5862be4c4",
    },
    "linux-arm64": {
        "asset": "cpython-3.14.11+20261215-aarch64-unknown-linux-gnu-install_only.tar.gz",
        "size": 53047687,
        "sha256": "5426f31ae33f3ace9fed4fea4a381ba8d2592792778933de9e44ca20e2a1805c",
    },
    "linux-x64": {
        "asset": "cpython-3.14.11+20261215-x86_64-unknown-linux-gnu-install_only.tar.gz",
        "size": 68364258,
        "sha256": "a4077fcbc4043af06bde0e6739bacc660dcbacb52d39d0f69287031f6113d018",
    },
}
EXPECTED_RUNNERS = {
    "darwin-arm64": "macos-15",
    "darwin-x64": "macos-15-intel",
    "linux-arm64": "ubuntu-24.04-arm",
    "linux-x64": "ubuntu-24.04",
}
EXPECTED_PLATFORM_FLOOR = {
    "darwin-arm64": (11, 0),
    "darwin-x64": (10, 15),
    "linux-arm64": (2, 17),
    "linux-x64": (2, 17),
}
EXPECTED_RUNTIME_SPDX = {"PSF-2.0"}
EXPECTED_REPO_SPDX = {"MPL-2.0"}
EXPECTED_WHEEL_SPDX = {"MIT"}
EXPECTED_WHEEL_ARTIFACTS = {
    "darwin-arm64": {
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-macosx_11_0_arm64.whl", 182530, "cc7d000b00dad317f2a7498e5a1dad502aab02e1e174e6bd209e9c7b4eaece4b"),
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-macosx_11_0_arm64.whl", 341878, "3f0e9ac28fc067d4d34b88ae43c48e9489455c97fee9633d851f7eeed5a05d35"),
    },
    "darwin-x64": {
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-macosx_10_15_x86_64.whl", 190259, "3db641018e7a2de2f5c43c4130a9f6858ab7f1091c31bc9dab9fe8e5620ae39b"),
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-macosx_10_12_x86_64.whl", 347178, "c9d1aca01f49170fdcf5c92761b1fafe97f554b721ca4570c5949fff778f0d4b"),
    },
    "linux-arm64": {
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl", 805128, "e89399a0b45571b040cc90c71e88749f99681a15f04e42b74a59181bfbbcd9aa"),
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-manylinux_2_17_aarch64.manylinux2014_aarch64.whl", 373963, "07deecbfce94c78473018bc7d10b337cc651d12df87a1eb2cb3e4024bc9c33d0"),
    },
    "linux-x64": {
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl", 820452, "33a42822785818bfb7622680a044ac602ff6552c4fd42b126d6ffeee0829e041"),
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", 371623, "eac2f5dbafd585dfe31f86a23ebf0d3ba480a9d49ebc87947267b5608d4ea0cd"),
    },
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SHA256_REF = re.compile(r"^sha256:([0-9a-f]{64})$")
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+!_-]*$")
_SPDX_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
_SIGNING = {"VERIFIED", "BLOCKED", "NOT_RUN"}
_MACOS_TAG = re.compile(r"^macosx_(\d+)_(\d+)_(arm64|x86_64)$")
_MANYLINUX_TAG = re.compile(r"^(?:manylinux_2_(\d+)|manylinux2014)_(aarch64|x86_64)$")
_DIRECT_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;#]+)$")
_LOCK_PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s]+)\s+--hash=sha256:([0-9a-f]{64})$")
_LOCK_TARGET = re.compile(r"^#\s*target:\s*(\S+)$")


class ValidationError(ValueError):
    """The portable input contract is incomplete or inconsistent."""


def _fail(message: str) -> None:
    raise ValidationError(message)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{where}: expected an object")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list) or not value:
        _fail(f"{where}: expected a non-empty list")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{where}: expected a non-empty string")
    return value


def _positive_int(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        _fail(f"{where}: expected a positive integer")
    return value


def _hex_digest(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        _fail(f"{where}: expected a lowercase 64-character sha256")
    return value


def _version_pair(value: Any, where: str) -> tuple[int, int]:
    text = _text(value, where)
    match = re.fullmatch(r"(\d+)\.(\d+)", text)
    if not match:
        _fail(f"{where}: expected major.minor version")
    return int(match.group(1)), int(match.group(2))


def _spdx_id(value: Any, allowed: set[str], where: str) -> str:
    text = _text(value, where)
    if not _SPDX_ID.fullmatch(text):
        _fail(f"{where}: invalid SPDX identifier")
    if text not in allowed:
        _fail(f"{where}: SPDX identifier is not in the approved whitelist")
    return text


def _check_wheel_url(value: Any, filename: str, where: str) -> None:
    url = _text(value, where)
    if any(char in url for char in ("\\", "\x00", "\r", "\n")):
        _fail(f"{where}: unsafe URL characters")
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.netloc != "files.pythonhosted.org"
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        _fail(f"{where}: expected the pinned https://files.pythonhosted.org host")
    path = parts.path
    # Reject encoded traversal before any consumer might unquote the path.
    if unquote(path) != path:
        _fail(f"{where}: percent-encoded characters are not allowed in wheel path")
    if not path.startswith("/packages/") or not path.endswith("/" + filename):
        _fail(f"{where}: not pinned to the exact wheel filename")
    segments = path.split("/")
    if any(segment in ("", ".", "..") for segment in segments[1:]):
        _fail(f"{where}: path traversal or empty path segment")
    if posixpath.normpath(path) != path:
        _fail(f"{where}: non-canonical wheel URL path")


def _parse_wheel_identity(filename: Any, where: str) -> dict[str, Any]:
    name = _text(filename, f"{where}.filename")
    if (
        name != Path(name).name
        or "/" in name
        or "\\" in name
        or not name.endswith(".whl")
    ):
        _fail(f"{where}: unsafe or non-wheel filename")
    parts = name[:-4].split("-")
    if len(parts) not in (5, 6):
        _fail(f"{where}: malformed wheel filename")
    distribution, version = parts[0], parts[1]
    tags = parts[-3:]
    py_tags, abi_tags, platform_tags = (set(item.split(".")) for item in tags)
    if any(not tag for group in (py_tags, abi_tags, platform_tags) for tag in group):
        _fail(f"{where}: empty wheel tag")
    return {
        "distribution": _norm(distribution),
        "version": version,
        "python_tags": py_tags,
        "abi_tags": abi_tags,
        "platform_tags": platform_tags,
    }


def _check_wheel_pair(wheel: Any, target: dict[str, Any], abi: str, where: str) -> None:
    item = _mapping(wheel, where)
    name = _text(item.get("name"), f"{where}.name")
    if name != _norm(name):
        _fail(f"{where}.name: must be normalized")
    if name not in EXPECTED_PACKAGES:
        _fail(f"{where}.name: package is outside the approved closure")
    version = _text(item.get("version"), f"{where}.version")
    if not _VERSION.fullmatch(version):
        _fail(f"{where}.version: malformed version")
    if version != EXPECTED_PACKAGES[name]:
        _fail(f"{where}.version: version differs from the approved closure")
    expected_artifact = EXPECTED_WHEEL_ARTIFACTS[target["id"]].get(name)
    if expected_artifact is None:
        _fail(f"{where}.name: package has no pinned artifact for {target['id']}")
    if (item.get("filename"), item.get("size"), item.get("sha256")) != expected_artifact:
        _fail(f"{where}: filename/size/sha256 differ from the pinned wheel artifact")
    identity = _parse_wheel_identity(item.get("filename"), where)
    if identity["distribution"] != name or identity["version"] != version:
        _fail(f"{where}: filename disagrees with name/version")
    py_tags = identity["python_tags"]
    abi_tags = identity["abi_tags"]
    platform_tags = identity["platform_tags"]
    pure = py_tags == {"py3"} and abi_tags == {"none"} and platform_tags == {"any"}
    if not pure:
        if abi not in py_tags or abi not in abi_tags:
            _fail(f"{where}: incompatible CPython/ABI wheel tag")
        allowed = set(target["wheel_platform_tags"])
        if not (platform_tags & allowed):
            _fail(f"{where}: incompatible platform wheel tag")
    _positive_int(item.get("size"), f"{where}.size")
    _hex_digest(item.get("sha256"), f"{where}.sha256")
    filename = item["filename"]
    _check_wheel_url(item.get("url"), filename, f"{where}.url")
    _spdx_id(item.get("license"), EXPECTED_WHEEL_SPDX, f"{where}.license")


def _parse_lock(text: Any, target_id: str, where: str) -> dict[str, tuple[str, str]]:
    if not isinstance(text, str) or not text.strip():
        _fail(f"{where}: lock is missing or empty")
    entries: dict[str, tuple[str, str]] = {}
    headers: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            match = _LOCK_TARGET.fullmatch(line)
            if match:
                headers.append(match.group(1))
            continue
        match = _LOCK_PIN.fullmatch(line)
        if not match:
            _fail(f"{where}:{lineno}: unpinned or unhashed requirement")
        name = _norm(match.group(1))
        if name in entries:
            _fail(f"{where}:{lineno}: duplicate package {name}")
        entries[name] = (match.group(2), match.group(3))
    if headers != [target_id]:
        _fail(f"{where}: must declare exactly '# target: {target_id}'")
    if not entries:
        _fail(f"{where}: empty requirement set")
    return entries


def _parse_direct(requirements_text: Any, where: str) -> dict[str, str]:
    if not isinstance(requirements_text, str):
        _fail(f"{where}: expected text")
    pins: dict[str, str] = {}
    for lineno, raw in enumerate(requirements_text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _DIRECT_PIN.fullmatch(line)
        if not match:
            _fail(f"{where}:{lineno}: direct requirements must be exact pins")
        name = _norm(match.group(1))
        if name in pins:
            _fail(f"{where}:{lineno}: duplicate direct requirement {name}")
        pins[name] = match.group(2)
    if not pins:
        _fail(f"{where}: no direct requirements declared")
    return pins


def validate_contract(
    document: dict[str, Any],
    locks: dict[str, str],
    requirements_text: str,
) -> None:
    """Raise ValidationError unless the complete portable input contract holds."""
    doc = _mapping(document, "document")
    if doc.get("schema_version") != 1:
        _fail("document.schema_version: expected 1")
    if doc.get("product") != "report-to-crash-verify":
        _fail("document.product: unexpected product")
    if doc.get("requirements_file") != "requirements.txt":
        _fail("document.requirements_file: expected requirements.txt")

    python = _mapping(doc.get("python"), "document.python")
    for key, expected in EXPECTED_PYTHON.items():
        if python.get(key) != expected:
            _fail(f"document.python.{key}: differs from the pinned Python/ABI")
    python_version = EXPECTED_PYTHON["version"]
    abi = EXPECTED_PYTHON["abi"]
    major_minor = ".".join(python_version.split(".")[:2])

    direct = _mapping(doc.get("direct_requirements"), "document.direct_requirements")
    if not direct:
        _fail("document.direct_requirements: must not be empty")
    normalized_direct: dict[str, str] = {}
    for raw_name, raw_version in direct.items():
        if not isinstance(raw_name, str) or raw_name != _norm(raw_name):
            _fail("document.direct_requirements: names must be normalized")
        item = _text(raw_version, f"direct_requirements.{raw_name}")
        if not _VERSION.fullmatch(item):
            _fail(f"direct_requirements.{raw_name}: malformed version")
        normalized_direct[raw_name] = item
    pins = _parse_direct(requirements_text, "requirements.txt")
    if normalized_direct != EXPECTED_DIRECT:
        _fail("document.direct_requirements: differs from approved direct pins")
    if pins != normalized_direct:
        _fail("requirements.txt: direct pins drifted from the declared contract")
    if pins != EXPECTED_DIRECT:
        _fail("requirements.txt: direct pins differ from approved pins")

    required_raw = _list(doc.get("required_packages"), "document.required_packages")
    required: list[str] = []
    for index, raw_name in enumerate(required_raw):
        name = _text(raw_name, f"required_packages[{index}]")
        if name != _norm(name) or name in required:
            _fail("document.required_packages: non-normalized or duplicate name")
        required.append(name)
    required_set = set(required)
    if not set(normalized_direct) <= required_set:
        _fail("document.required_packages: omits a direct dependency")
    if required_set != set(EXPECTED_PACKAGES):
        _fail("document.required_packages: differs from the complete approved closure")

    source = _mapping(doc.get("runtime_source"), "document.runtime_source")
    for key, expected in EXPECTED_RUNTIME_SOURCE.items():
        if key == "repository_license":
            _spdx_id(source.get(key), EXPECTED_REPO_SPDX,
                     "runtime_source.repository_license")
        elif source.get(key) != expected:
            _fail(f"runtime_source.{key}: differs from the pinned upstream source")
    project = EXPECTED_RUNTIME_SOURCE["project"]
    repo_url = EXPECTED_RUNTIME_SOURCE["repository_url"]
    tag = EXPECTED_RUNTIME_SOURCE["release_tag"]

    targets_raw = _list(doc.get("targets"), "document.targets")
    targets: dict[str, dict[str, Any]] = {}
    for index, raw_target in enumerate(targets_raw):
        target = _mapping(raw_target, f"targets[{index}]")
        target_id = _text(target.get("id"), f"targets[{index}].id")
        if target_id in targets:
            _fail(f"targets[{index}]: duplicate target {target_id}")
        targets[target_id] = target
    if set(targets) != set(TARGET_IDS):
        _fail("document.targets: must contain exactly the four chosen targets")

    if not isinstance(locks, dict) or set(locks) != set(TARGET_IDS):
        _fail("locks: must supply one lock per exact target")

    runtime_assets: set[str] = set()
    for target_id in TARGET_IDS:
        target = targets[target_id]
        where = f"targets.{target_id}"
        os_name, arch, triple = _PLATFORM[target_id]
        if (target.get("os"), target.get("arch"), target.get("triple")) != (
            os_name, arch, triple
        ):
            _fail(f"{where}: OS/architecture/triple must match target id")
        runner = _text(target.get("runner"), f"{where}.runner")
        if runner != EXPECTED_RUNNERS[target_id]:
            _fail(f"{where}.runner: does not match the pinned native runner")
        if not isinstance(target.get("runner_verified"), bool):
            _fail(f"{where}.runner_verified: expected boolean")

        minimum_os = target.get("minimum_os")
        minimum_glibc = target.get("minimum_glibc")
        floor_major, floor_minor = EXPECTED_PLATFORM_FLOOR[target_id]
        if os_name == "darwin":
            if not isinstance(minimum_os, str) or not re.fullmatch(r"\d+\.\d+", minimum_os):
                _fail(f"{where}.minimum_os: expected macOS version")
            if minimum_os != f"{floor_major}.{floor_minor}":
                _fail(f"{where}.minimum_os: differs from the pinned platform floor")
            if minimum_glibc is not None:
                _fail(f"{where}.minimum_glibc: must be null on macOS")
        else:
            if not isinstance(minimum_glibc, str) or not re.fullmatch(r"\d+\.\d+", minimum_glibc):
                _fail(f"{where}.minimum_glibc: expected glibc version")
            if minimum_glibc != f"{floor_major}.{floor_minor}":
                _fail(f"{where}.minimum_glibc: differs from the pinned platform floor")
            if minimum_os is not None:
                _fail(f"{where}.minimum_os: must be null on Linux")

        allowed_tags = _list(target.get("wheel_platform_tags"), f"{where}.wheel_platform_tags")
        if len(set(allowed_tags)) != len(allowed_tags):
            _fail(f"{where}.wheel_platform_tags: duplicate tag")
        arch_tag = "aarch64" if arch == "arm64" else "x86_64"
        darwin_arch_tag = "arm64" if arch == "arm64" else "x86_64"
        for raw_tag in allowed_tags:
            tag_value = _text(raw_tag, f"{where}.wheel_platform_tags")
            if os_name == "darwin":
                match = _MACOS_TAG.fullmatch(tag_value)
                if match is None or match.group(3) != darwin_arch_tag:
                    _fail(f"{where}.wheel_platform_tags: incompatible with {arch}/{os_name}")
                tag_floor = (int(match.group(1)), int(match.group(2)))
                platform_floor = (floor_major, floor_minor)
            else:
                match = _MANYLINUX_TAG.fullmatch(tag_value)
                if match is None or match.group(2) != arch_tag:
                    _fail(f"{where}.wheel_platform_tags: incompatible with {arch}/{os_name}")
                tag_floor = (2, int(match.group(1))) if match.group(1) else (2, 17)
                platform_floor = (floor_major, floor_minor)
            if tag_floor > platform_floor:
                _fail(f"{where}.wheel_platform_tags: {tag_value} requires a newer platform than the pinned floor")

        signing = _mapping(target.get("signing"), f"{where}.signing")
        if signing.get("status") not in _SIGNING:
            _fail(f"{where}.signing.status: unknown status")
        _text(signing.get("observed"), f"{where}.signing.observed")

        runtime = _mapping(target.get("runtime"), f"{where}.runtime")
        asset = _text(runtime.get("asset"), f"{where}.runtime.asset")
        if asset in runtime_assets or Path(asset).name != asset:
            _fail(f"{where}.runtime.asset: duplicate or unsafe filename")
        runtime_assets.add(asset)
        expected_asset = f"cpython-{python_version}+{tag}-{triple}-install_only.tar.gz"
        expected_runtime = EXPECTED_RUNTIME_ASSETS[target_id]
        if asset != expected_asset or expected_runtime["asset"] != asset:
            _fail(f"{where}.runtime.asset: does not match the pinned Python, release and target")
        expected_url = (
            f"{repo_url}/releases/download/{tag}/{quote(asset, safe='-._~')}")
        if runtime.get("url") != expected_url:
            _fail(f"{where}.runtime.url: must be the exact pinned downstream URL")
        if runtime.get("size") != expected_runtime["size"]:
            _fail(f"{where}.runtime.size: differs from the pinned runtime asset")
        if runtime.get("sha256") != expected_runtime["sha256"]:
            _fail(f"{where}.runtime.sha256: differs from the pinned runtime asset")
        if runtime.get("archive_root") != "python":
            _fail(f"{where}.runtime.archive_root: expected python")
        if runtime.get("python_executable") != f"python/bin/python{major_minor}":
            _fail(f"{where}.runtime.python_executable: unexpected interpreter path")
        license_info = _mapping(runtime.get("license"), f"{where}.runtime.license")
        _spdx_id(license_info.get("primary_spdx"), EXPECTED_RUNTIME_SPDX,
                 f"{where}.runtime.license.primary_spdx")
        if license_info.get("archive_license_file") != (
            f"python/lib/python{major_minor}/LICENSE.txt"
        ):
            _fail(f"{where}.runtime.license.archive_license_file: unexpected path")
        _positive_int(license_info.get("bundle_file_count"),
                      f"{where}.runtime.license.bundle_file_count")
        if not isinstance(license_info.get("third_party_notices_complete"), bool):
            _fail(f"{where}.runtime.license.third_party_notices_complete: expected boolean")

        wheels_raw = _list(target.get("wheels"), f"{where}.wheels")
        wheels: dict[str, dict[str, Any]] = {}
        for index, wheel in enumerate(wheels_raw):
            wheel_where = f"{where}.wheels[{index}]"
            _check_wheel_pair(wheel, target, abi, wheel_where)
            name = wheel["name"]
            if name in wheels:
                _fail(f"{wheel_where}: duplicate wheel name")
            wheels[name] = wheel
        if set(wheels) != required_set:
            _fail(f"{where}.wheels: closure differs from required_packages")
        for name, version in normalized_direct.items():
            if wheels[name]["version"] != version:
                _fail(f"{where}.wheels[{name}]: direct dependency version drift")

        lock_entries = _parse_lock(locks[target_id], target_id,
                                  f"locks.{target_id}")
        if set(lock_entries) != required_set:
            _fail(f"locks.{target_id}: closure differs from required_packages")
        for name, (version, digest) in lock_entries.items():
            wheel = wheels[name]
            if (version, digest) != (wheel["version"], wheel["sha256"]):
                _fail(f"locks.{target_id}:{name}: version/hash disagrees with targets.json")


def validate_repository(root: str | Path) -> dict[str, Any]:
    """Read and validate the repository's portable inputs; return a summary."""
    root_path = Path(root)
    targets_path = root_path / "packaging/platforms/targets.json"
    try:
        document = json.loads(targets_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        _fail(f"{targets_path}: cannot read targets metadata ({exc})")
    if not isinstance(document, dict):
        _fail("document: expected an object")
    raw_targets = document.get("targets")
    if not isinstance(raw_targets, list):
        _fail("document.targets: expected a list")
    ids = [
        item.get("id") for item in raw_targets
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    ]
    locks: dict[str, str] = {}
    for target_id in ids:
        if (
            target_id in ("", ".", "..")
            or target_id != Path(target_id).name
            or "/" in target_id
            or "\\" in target_id
        ):
            continue
        lock_path = root_path / "packaging/runtime/locks" / f"{target_id}.txt"
        try:
            locks[target_id] = lock_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            _fail(f"{lock_path}: cannot read lock ({exc})")
    try:
        requirements_text = (root_path / "requirements.txt").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        _fail(f"requirements.txt: cannot read ({exc})")
    validate_contract(document, locks, requirements_text)

    unresolved: list[str] = []
    for target in document["targets"]:
        target_id = target["id"]
        if not target["runner_verified"]:
            unresolved.append(
                f"{target_id}: native runner ({target['runner']}) not yet executed")
        signing = target["signing"]
        if signing["status"] != "VERIFIED":
            unresolved.append(
                f"{target_id}: code signing {signing['status']}: {signing['observed']}")
        if not target["runtime"]["license"]["third_party_notices_complete"]:
            unresolved.append(
                f"{target_id}: third-party notices not yet assembled")
    return {
        "contract_valid": True,
        "metadata_ready": not unresolved,
        "targets": list(TARGET_IDS),
        "python": document["python"]["version"],
        "abi": document["python"]["abi"],
        "packages": sorted(document["required_packages"]),
        "unresolved": unresolved,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate portable runtime pins, wheel locks and licence metadata.")
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the parent of tools/)")
    parser.add_argument(
        "--contract-only", action="store_true",
        help="exit 0 when the input contract is valid even if P0 readiness remains false")
    args = parser.parse_args(argv)
    try:
        summary = validate_repository(args.root)
    except (ValidationError, UnicodeError) as exc:
        print(json.dumps(
            {"contract_valid": False, "metadata_ready": False, "error": str(exc)},
            sort_keys=True))
        return 1
    print(json.dumps(summary, indent=2, sort_keys=True))
    if not summary["metadata_ready"] and not args.contract_only:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Pure-data tests for the P0 portable input contract.

The tests do not download anything. Real wheel/runtime research evidence lives
in docs/portable-feasibility-v0.5.md and packaging/platforms/targets.json.
"""

from __future__ import annotations

import copy
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools.check_portable_inputs import (
    ValidationError,
    main,
    validate_contract,
    validate_repository,
)


ROOT = Path(__file__).resolve().parents[1]
TARGET_IDS = ("darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64")
PLATFORMS = {
    "darwin-arm64": (
        ("darwin", "arm64", "aarch64-apple-darwin", "macos-15", "11.0", None,
         ["macosx_11_0_arm64"]),
        ("macosx_11_0_arm64", "macosx_11_0_arm64"),
    ),
    "darwin-x64": (
        ("darwin", "x64", "x86_64-apple-darwin", "macos-15-intel", "10.15", None,
         ["macosx_10_15_x86_64", "macosx_10_12_x86_64"]),
        ("macosx_10_15_x86_64", "macosx_10_12_x86_64"),
    ),
    "linux-arm64": (
        ("linux", "arm64", "aarch64-unknown-linux-gnu", "ubuntu-24.04-arm", None, "2.17",
         ["manylinux_2_17_aarch64", "manylinux2014_aarch64"]),
        ("manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64",
         "manylinux_2_17_aarch64.manylinux2014_aarch64"),
    ),
    "linux-x64": (
        ("linux", "x64", "x86_64-unknown-linux-gnu", "ubuntu-24.04", None, "2.17",
         ["manylinux_2_17_x86_64", "manylinux2014_x86_64"]),
        ("manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64",
         "manylinux_2_17_x86_64.manylinux2014_x86_64"),
    ),
}
PACKAGES = {
    "attrs": "26.1.0",
    "jsonschema": "4.26.0",
    "jsonschema-specifications": "2025.9.1",
    "pyyaml": "6.0.5",
    "referencing": "0.37.0",
    "rpds-py": "2026.9.1",
}
DIRECT = {"jsonschema": "4.26.0", "pyyaml": "6.0.5"}
REQUIREMENTS = "# Python >= 3.11\njsonschema==4.26.0\nPyYAML==6.0.5\n"
RUNTIME_ASSETS = {
    "darwin-arm64": (
        "cpython-3.14.11+20261215-aarch64-apple-darwin-install_only.tar.gz",
        24283713,
        "1484d8e95022ead98930a7adb668a33f318c23e99ac148b416d8b9c31f37fcd9"),
    "darwin-x64": (
        "cpython-3.14.11+20261215-x86_64-apple-darwin-install_only.tar.gz",
        24174851,
        "addf05290dabf0e21a07d7e623529e5beda6df65d1e7b8d3118a04e5862be4c4"),
    "linux-arm64": (
        "cpython-3.14.11+20261215-aarch64-unknown-linux-gnu-install_only.tar.gz",
        53047687,
        "5426f31ae33f3ace9fed4fea4a381ba8d2592792778933de9e44ca20e2a1805c"),
    "linux-x64": (
        "cpython-3.14.11+20261215-x86_64-unknown-linux-gnu-install_only.tar.gz",
        68364258,
        "a4077fcbc4043af06bde0e6739bacc660dcbacb52d39d0f69287031f6113d018"),
}
WHEEL_ARTIFACTS = {
    "darwin-arm64": {
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-macosx_11_0_arm64.whl", 182530, "cc7d000b00dad317f2a7498e5a1dad502aab02e1e174e6bd209e9c7b4eaece4b"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-macosx_11_0_arm64.whl", 341878, "3f0e9ac28fc067d4d34b88ae43c48e9489455c97fee9633d851f7eeed5a05d35"),
    },
    "darwin-x64": {
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-macosx_10_15_x86_64.whl", 190259, "3db641018e7a2de2f5c43c4130a9f6858ab7f1091c31bc9dab9fe8e5620ae39b"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-macosx_10_12_x86_64.whl", 347178, "c9d1aca01f49170fdcf5c92761b1fafe97f554b721ca4570c5949fff778f0d4b"),
    },
    "linux-arm64": {
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl", 805128, "e89399a0b45571b040cc90c71e88749f99681a15f04e42b74a59181bfbbcd9aa"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-manylinux_2_17_aarch64.manylinux2014_aarch64.whl", 373963, "07deecbfce94c78473018bc7d10b337cc651d12df87a1eb2cb3e4024bc9c33d0"),
    },
    "linux-x64": {
        "attrs": ("attrs-26.1.0-py3-none-any.whl", 67548, "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        "jsonschema": ("jsonschema-4.26.0-py3-none-any.whl", 90630, "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        "jsonschema-specifications": ("jsonschema_specifications-2025.9.1-py3-none-any.whl", 18437, "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        "pyyaml": ("pyyaml-6.0.5-cp314-cp314-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl", 820452, "33a42822785818bfb7622680a044ac602ff6552c4fd42b126d6ffeee0829e041"),
        "referencing": ("referencing-0.37.0-py3-none-any.whl", 26766, "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        "rpds-py": ("rpds_py-2026.9.1-cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", 371623, "eac2f5dbafd585dfe31f86a23ebf0d3ba480a9d49ebc87947267b5608d4ea0cd"),
    },
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _filename(name: str, version: str, target: str) -> str:
    if name == "pyyaml":
        return f"pyyaml-{version}-cp314-cp314-{PLATFORMS[target][1][0]}.whl"
    if name == "rpds-py":
        return f"rpds_py-{version}-cp314-cp314-{PLATFORMS[target][1][1]}.whl"
    return f"{name.replace('-', '_')}-{version}-py3-none-any.whl"


def _lock_text(target: str, wheels: list[dict]) -> str:
    lines = [
        f"# Portable runtime lock: {target}",
        f"# target: {target}",
        "# python: cp314 / 3.14.11",
        "# source metadata: packaging/platforms/targets.json",
    ]
    for wheel in sorted(wheels, key=lambda item: item["name"]):
        lines.append(f"{wheel['name']}=={wheel['version']} --hash=sha256:{wheel['sha256']}")
    return "\n".join(lines) + "\n"


def valid_contract():
    targets = []
    locks = {}
    for target in TARGET_IDS:
        values = PLATFORMS[target][0]
        os_name, arch, triple, runner, minimum_os, minimum_glibc, tags = values
        runtime_asset, runtime_size, runtime_sha = RUNTIME_ASSETS[target]
        wheels = []
        for name, version in PACKAGES.items():
            filename, size, sha256 = WHEEL_ARTIFACTS[target][name]
            wheels.append({
                "name": name,
                "version": version,
                "filename": filename,
                "size": size,
                "sha256": sha256,
                "url": f"https://files.pythonhosted.org/packages/synthetic/{filename}",
                "license": "MIT",
            })
        targets.append({
            "id": target,
            "os": os_name,
            "arch": arch,
            "triple": triple,
            "runner": runner,
            "runner_verified": False,
            "minimum_os": minimum_os,
            "minimum_glibc": minimum_glibc,
            "wheel_platform_tags": list(tags),
            "signing": {
                "status": "BLOCKED",
                "observed": "synthetic fixture: native signing not verified",
            },
            "runtime": {
                "asset": runtime_asset,
                "url": (
                    "https://github.com/astral-sh/python-build-standalone/"
                    "releases/download/20261215/"
                    f"{runtime_asset.replace('+', '%2B')}"),
                "size": runtime_size,
                "sha256": runtime_sha,
                "archive_root": "python",
                "python_executable": "python/bin/python3.14",
                "license": {
                    "primary_spdx": "PSF-2.0",
                    "archive_license_file": "python/lib/python3.14/LICENSE.txt",
                    "bundle_file_count": 44,
                    "third_party_notices_complete": False,
                },
            },
            "wheels": wheels,
        })
        locks[target] = _lock_text(target, wheels)
    document = {
        "schema_version": 1,
        "product": "report-to-crash-verify",
        "python": {"implementation": "cp", "version": "3.14.11", "abi": "cp314"},
        "requirements_file": "requirements.txt",
        "direct_requirements": dict(DIRECT),
        "required_packages": sorted(PACKAGES),
        "runtime_source": {
            "project": "astral-sh/python-build-standalone",
            "repository_url": "https://github.com/astral-sh/python-build-standalone",
            "release_tag": "20261215",
            "release_url": (
                "https://github.com/astral-sh/python-build-standalone/releases/tag/20261215"),
            "commit": "e71e6429170678ded6b7c5033cb9a71254df6260",
            "immutable": True,
            "repository_license": "MPL-2.0",
        },
        "targets": targets,
    }
    return document, locks, REQUIREMENTS


class ValidatorTests(unittest.TestCase):
    def assert_invalid(self, document, locks, requirements=REQUIREMENTS):
        with self.assertRaises(ValidationError):
            validate_contract(document, locks, requirements)

    def target(self, document, target_id):
        return next(item for item in document["targets"] if item["id"] == target_id)

    def wheel(self, document, target_id, name):
        return next(item for item in self.target(document, target_id)["wheels"]
                    if item["name"] == name)

    def test_valid_fixture(self):
        document, locks, requirements = valid_contract()
        validate_contract(document, locks, requirements)

    def test_missing_platform_is_rejected(self):
        document, locks, _ = valid_contract()
        document["targets"].pop()
        self.assert_invalid(document, locks)

    def test_duplicate_platform_is_rejected(self):
        document, locks, _ = valid_contract()
        document["targets"].append(copy.deepcopy(document["targets"][0]))
        self.assert_invalid(document, locks)

    def test_runtime_source_is_required(self):
        for field in ("repository_url", "release_tag", "commit", "repository_license"):
            with self.subTest(field=field):
                document, locks, _ = valid_contract()
                document["runtime_source"][field] = ""
                self.assert_invalid(document, locks)

    def test_runtime_digest_is_required(self):
        document, locks, _ = valid_contract()
        self.target(document, "linux-x64")["runtime"]["sha256"] = ""
        self.assert_invalid(document, locks)

    def test_runtime_download_must_be_pinned(self):
        document, locks, _ = valid_contract()
        self.target(document, "darwin-arm64")["runtime"]["url"] = (
            "https://github.com/astral-sh/python-build-standalone/"
            "releases/latest/download/runtime.tar.gz")
        self.assert_invalid(document, locks)

    def test_direct_requirements_drift_is_rejected(self):
        document, locks, _ = valid_contract()
        self.assert_invalid(
            document, locks, REQUIREMENTS.replace("jsonschema==4.26.0",
                                                   "jsonschema==4.25.0"))

    def test_direct_requirement_must_match_target_version(self):
        document, locks, _ = valid_contract()
        for target in document["targets"]:
            for wheel in target["wheels"]:
                if wheel["name"] == "jsonschema":
                    wheel["version"] = "4.25.0"
                    wheel["filename"] = _filename("jsonschema", "4.25.0", target["id"])
            locks[target["id"]] = _lock_text(target["id"], target["wheels"])
        self.assert_invalid(document, locks)

    def test_transitive_requirement_missing_hash_is_rejected(self):
        document, locks, _ = valid_contract()
        locks["linux-arm64"] = "\n".join(
            line if not line.startswith("attrs==") else "attrs==26.1.0"
            for line in locks["linux-arm64"].splitlines()) + "\n"
        self.assert_invalid(document, locks)

    def test_transitive_requirement_missing_from_lock_is_rejected(self):
        document, locks, _ = valid_contract()
        locks["linux-x64"] = "\n".join(
            line for line in locks["linux-x64"].splitlines()
            if not line.startswith("attrs==")) + "\n"
        self.assert_invalid(document, locks)

    def test_transitive_requirement_missing_from_target_is_rejected(self):
        document, locks, _ = valid_contract()
        target = self.target(document, "darwin-x64")
        target["wheels"] = [w for w in target["wheels"] if w["name"] != "attrs"]
        locks["darwin-x64"] = _lock_text("darwin-x64", target["wheels"])
        self.assert_invalid(document, locks)

    def test_empty_lock_and_empty_wheels_are_rejected(self):
        document, locks, _ = valid_contract()
        locks["darwin-arm64"] = "# target: darwin-arm64\n"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        self.target(document, "darwin-arm64")["wheels"] = []
        locks["darwin-arm64"] = "# target: darwin-arm64\n"
        self.assert_invalid(document, locks)

    def test_incompatible_wheel_platform_is_rejected(self):
        document, locks, _ = valid_contract()
        wheel = self.wheel(document, "darwin-arm64", "pyyaml")
        wheel["filename"] = "pyyaml-6.0.5-cp314-cp314-macosx_10_15_x86_64.whl"
        self.assert_invalid(document, locks)

    def test_incompatible_cpython_abi_is_rejected(self):
        document, locks, _ = valid_contract()
        wheel = self.wheel(document, "linux-arm64", "rpds-py")
        wheel["filename"] = "rpds_py-2026.9.1-cp313-cp313-macosx_11_0_arm64.whl"
        self.assert_invalid(document, locks)

    def test_wheel_hash_mismatch_with_lock_is_rejected(self):
        document, locks, _ = valid_contract()
        self.wheel(document, "linux-arm64", "rpds-py")["sha256"] = "b" * 64
        self.assert_invalid(document, locks)

    def test_lock_header_target_mismatch_is_rejected(self):
        document, locks, _ = valid_contract()
        locks["darwin-x64"] = locks["darwin-x64"].replace(
            "# target: darwin-x64", "# target: darwin-arm64")
        self.assert_invalid(document, locks)

    def test_cache_without_hash_is_rejected(self):
        document, locks, _ = valid_contract()
        locks["darwin-arm64"] += "pip==26.3.1\n"
        self.assert_invalid(document, locks)

    def test_license_metadata_is_required(self):
        document, locks, _ = valid_contract()
        self.target(document, "linux-x64")["runtime"]["license"]["primary_spdx"] = ""
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        self.wheel(document, "linux-x64", "pyyaml")["license"] = ""
        self.assert_invalid(document, locks)

    def test_non_native_runner_architecture_is_rejected(self):
        document, locks, _ = valid_contract()
        self.target(document, "darwin-arm64")["runner"] = "macos-15-intel"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        self.target(document, "linux-x64")["runner"] = "ubuntu-24.04-arm"
        self.assert_invalid(document, locks)

    def test_runtime_asset_swap_between_targets_is_rejected(self):
        document, locks, _ = valid_contract()
        darwin = self.target(document, "darwin-arm64")
        linux = self.target(document, "linux-x64")
        darwin["runtime"], linux["runtime"] = (
            copy.deepcopy(linux["runtime"]), copy.deepcopy(darwin["runtime"]))
        self.assert_invalid(document, locks)

    def test_runtime_python_version_rename_is_rejected(self):
        document, locks, _ = valid_contract()
        document["python"]["version"] = "3.14.12"
        for target in document["targets"]:
            runtime = target["runtime"]
            runtime["asset"] = runtime["asset"].replace("3.14.11", "3.14.12")
            runtime["url"] = runtime["url"].replace("3.14.11", "3.14.12")
        self.assert_invalid(document, locks)

    def test_runtime_release_tag_retarget_is_rejected(self):
        document, locks, _ = valid_contract()
        source = document["runtime_source"]
        source["release_tag"] = "20261216"
        source["release_url"] = source["release_url"].replace("20261215", "20261216")
        for target in document["targets"]:
            target["runtime"]["url"] = target["runtime"]["url"].replace(
                "/20261215/", "/20261216/")
        self.assert_invalid(document, locks)

    def test_runtime_size_and_digest_are_pinned(self):
        for field, value in (("size", 1), ("sha256", "0" * 64)):
            with self.subTest(field=field):
                document, locks, _ = valid_contract()
                self.target(document, "linux-x64")["runtime"][field] = value
                self.assert_invalid(document, locks)

    def test_cli_fails_closed_when_unresolved(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--root", str(ROOT)])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 2)
        self.assertTrue(data["contract_valid"])
        self.assertFalse(data["metadata_ready"])
        self.assertTrue(data["unresolved"])

    def test_cli_contract_only_is_explicit_and_still_reports_readiness(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--root", str(ROOT), "--contract-only"])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertTrue(data["contract_valid"])
        self.assertFalse(data["metadata_ready"])
        self.assertTrue(data["unresolved"])

    def test_cli_invalid_contract_is_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / "packaging", root / "packaging")
            shutil.copy2(ROOT / "requirements.txt", root / "requirements.txt")
            targets = root / "packaging/platforms/targets.json"
            data = json.loads(targets.read_text(encoding="utf-8"))
            data["runtime_source"]["commit"] = "0" * 40
            targets.write_text(json.dumps(data), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--root", str(root)])
            payload = json.loads(out.getvalue())
            self.assertEqual(code, 1)
            self.assertFalse(payload["contract_valid"])
            self.assertFalse(payload["metadata_ready"])

    def test_coordinated_removal_of_transitive_package_is_rejected(self):
        document, locks, _ = valid_contract()
        document["required_packages"].remove("rpds-py")
        for target in document["targets"]:
            target["wheels"] = [w for w in target["wheels"] if w["name"] != "rpds-py"]
            locks[target["id"]] = _lock_text(target["id"], target["wheels"])
        self.assert_invalid(document, locks)

    def test_closure_cannot_shrink_to_direct_dependencies_only(self):
        document, locks, _ = valid_contract()
        document["required_packages"] = sorted(DIRECT)
        for target in document["targets"]:
            target["wheels"] = [w for w in target["wheels"] if w["name"] in DIRECT]
            locks[target["id"]] = _lock_text(target["id"], target["wheels"])
        self.assert_invalid(document, locks)

    def test_minimum_os_is_consistent_with_runtime_floor_and_wheel_tags(self):
        document, locks, _ = valid_contract()
        self.target(document, "darwin-x64")["minimum_os"] = "10.12"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        target = self.target(document, "darwin-arm64")
        target["wheel_platform_tags"].append("macosx_12_0_arm64")
        self.assert_invalid(document, locks)

    def test_minimum_glibc_is_consistent_with_runtime_floor_and_wheel_tags(self):
        document, locks, _ = valid_contract()
        self.target(document, "linux-x64")["minimum_glibc"] = "2.16"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        target = self.target(document, "linux-arm64")
        target["wheel_platform_tags"].append("manylinux_2_28_aarch64")
        self.assert_invalid(document, locks)

    def test_runner_latest_aliases_and_unplanned_labels_are_rejected(self):
        for target_id, runner in (
            ("darwin-arm64", "macos-latest"),
            ("linux-x64", "ubuntu-latest"),
            ("linux-arm64", "ubuntu-22.04-arm"),
        ):
            with self.subTest(target=target_id, runner=runner):
                document, locks, _ = valid_contract()
                self.target(document, target_id)["runner"] = runner
                self.assert_invalid(document, locks)

    def test_wheel_url_path_traversal_is_rejected(self):
        document, locks, _ = valid_contract()
        wheel = self.wheel(document, "darwin-arm64", "attrs")
        filename = wheel["filename"]
        for bad in (
            f"https://files.pythonhosted.org/packages/../evil/{filename}",
            f"https://files.pythonhosted.org/packages/%2e%2e/evil/{filename}",
            f"https://files.pythonhosted.org/packages/./evil/{filename}",
            f"https://files.pythonhosted.org/packages/evil%2f..%2fevil/{filename}",
        ):
            with self.subTest(url=bad):
                candidate = copy.deepcopy(document)
                self.wheel(candidate, "darwin-arm64", "attrs")["url"] = bad
                self.assert_invalid(candidate, locks)

    def test_spdx_license_whitelist_is_enforced(self):
        document, locks, _ = valid_contract()
        self.target(document, "linux-x64")["runtime"]["license"]["primary_spdx"] = "Proprietary"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        self.wheel(document, "linux-x64", "pyyaml")["license"] = "Apache-2.0"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        document["runtime_source"]["repository_license"] = "Unknown"
        self.assert_invalid(document, locks)
        document, locks, _ = valid_contract()
        self.wheel(document, "linux-x64", "pyyaml")["license"] = "MIT OR Apache-2.0"
        self.assert_invalid(document, locks)

    def test_repository_contract_is_valid(self):
        result = validate_repository(ROOT)
        self.assertTrue(result["contract_valid"], result)
        self.assertFalse(result["metadata_ready"])
        self.assertEqual(result["targets"], list(TARGET_IDS))
        self.assertEqual(result["packages"], sorted(PACKAGES))
        self.assertTrue(result["unresolved"])

    def test_wheel_artifact_fingerprint_is_pinned(self):
        document, locks, _ = valid_contract()
        target = self.target(document, "darwin-arm64")
        wheel = self.wheel(document, "darwin-arm64", "pyyaml")
        wheel["size"] += 1
        wheel["sha256"] = "e" * 64
        wheel["url"] = (
            "https://files.pythonhosted.org/packages/forged/"
            + wheel["filename"])
        locks["darwin-arm64"] = _lock_text("darwin-arm64", target["wheels"])
        self.assert_invalid(document, locks)

    def test_pure_wheel_cannot_be_renamed_to_platform_wheel(self):
        document, locks, _ = valid_contract()
        target = self.target(document, "darwin-arm64")
        wheel = self.wheel(document, "darwin-arm64", "attrs")
        wheel["filename"] = "attrs-26.1.0-cp314-cp314-macosx_11_0_arm64.whl"
        wheel["url"] = (
            "https://files.pythonhosted.org/packages/synthetic/"
            + wheel["filename"])
        locks["darwin-arm64"] = _lock_text("darwin-arm64", target["wheels"])
        self.assert_invalid(document, locks)

    def test_older_macos_arm64_tag_cannot_replace_native_wheel(self):
        document, locks, _ = valid_contract()
        target = self.target(document, "darwin-arm64")
        target["wheel_platform_tags"].append("macosx_10_9_arm64")
        wheel = self.wheel(document, "darwin-arm64", "pyyaml")
        wheel["filename"] = "pyyaml-6.0.5-cp314-cp314-macosx_10_9_arm64.whl"
        wheel["url"] = (
            "https://files.pythonhosted.org/packages/synthetic/"
            + wheel["filename"])
        locks["darwin-arm64"] = _lock_text("darwin-arm64", target["wheels"])
        self.assert_invalid(document, locks)


if __name__ == "__main__":
    unittest.main()

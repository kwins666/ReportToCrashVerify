"""License mirror generation tests for portable Linux archives."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
import zipfile

from tools.portable_licenses import LicenseError, build_license_mirror, render_notices


WHEELS = (
    ("attrs", "attrs-26.1.0-py3-none-any.whl", "attrs-26.1.0.dist-info/licenses/LICENSE"),
    ("jsonschema", "jsonschema-4.26.0-py3-none-any.whl", "jsonschema-4.26.0.dist-info/licenses/COPYING"),
    ("jsonschema-specifications", "jsonschema_specifications-2025.9.1-py3-none-any.whl", "jsonschema_specifications-2025.9.1.dist-info/licenses/COPYING"),
    ("pyyaml", "pyyaml-6.0.5-cp314-cp314-manylinux_2_17_x86_64.whl", "pyyaml-6.0.5.dist-info/licenses/LICENSE"),
    ("referencing", "referencing-0.37.0-py3-none-any.whl", "referencing-0.37.0.dist-info/licenses/COPYING"),
    ("rpds-py", "rpds_py-2026.9.1-cp314-cp314-manylinux_2_17_x86_64.whl", "rpds_py-2026.9.1.dist-info/licenses/LICENSE"),
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _runtime_files(extra_license: bool = False, tamper_vendor: bool = False) -> dict[str, bytes]:
    files = {
        "python/lib/python3.14/LICENSE.txt": b"CPython stdlib license\n",
        "python/lib/python3.14/site-packages/pip-26.3.1.dist-info/licenses/LICENSE.txt": b"pip license\n",
        "python/lib/python3.14/site-packages/pip-26.3.1.dist-info/licenses/AUTHORS.txt": b"pip authors\n",
        "python/bin/python3.14": b"fake executable\n",
    }
    for i in range(20):
        rel = f"src/pip/_vendor/v{i:02d}/LICENSE"
        data = f"vendor {i} license\n".encode()
        files["python/lib/python3.14/site-packages/pip-26.3.1.dist-info/licenses/" + rel] = data
        files[f"python/lib/python3.14/site-packages/pip/_vendor/v{i:02d}/LICENSE"] = (
            data + b"tampered\n" if tamper_vendor and i == 0 else data
        )
    if extra_license:
        files["python/lib/python3.14/evil/LICENSE"] = b"unexpected\n"
    return files


def _make_tar(path: Path, files: dict[str, bytes]) -> tuple[int, str]:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith("python3.14") else 0o644
            archive.addfile(info, io.BytesIO(data))
    payload = path.read_bytes()
    return len(payload), _sha(payload)


def _fixture(root: Path, *, extra_license: bool = False, tamper_vendor: bool = False) -> dict:
    upstream = root / "upstream"
    (upstream / "licenses").mkdir(parents=True)
    verified = []
    for i in range(25):
        name = "LICENSE" if i == 0 else f"LICENSE.component{i:02d}.txt"
        data = f"upstream component {i}\n".encode()
        (upstream / "licenses" / name).write_bytes(data)
        verified.append({"path": name, "size": len(data), "sha256": _sha(data)})
    (upstream / "manifest.json").write_text(json.dumps({
        "commit": "e71e6429170678ded6b7c5033cb9a71254df6260",
        "tree": "e0dea4068ab5bab4bb4c00a6976b36a59cfaac93",
        "release_tag": "20261215",
        "files": verified,
    }), encoding="utf-8")

    runtime_archive = root / "cpython-3.14.11+20261215-x86_64-unknown-linux-gnu-install_only.tar.gz"
    size, digest = _make_tar(runtime_archive, _runtime_files(extra_license, tamper_vendor))
    wheels_dir = root / "wheels"
    wheels_dir.mkdir()
    wheels = []
    for index, (name, filename, member) in enumerate(WHEELS):
        payload = f"package {index} license\n".encode()
        wheel_path = wheels_dir / filename
        with zipfile.ZipFile(wheel_path, "w") as archive:
            archive.writestr(member, payload)
        raw = wheel_path.read_bytes()
        wheels.append({
            "name": name,
            "version": filename.split("-")[1],
            "filename": filename,
            "size": len(raw),
            "sha256": _sha(raw),
        })
    target = {
        "id": "linux-x64",
        "os": "linux",
        "triple": "x86_64-unknown-linux-gnu",
        "arch": "x64",
        "minimum_glibc": "2.28",
        "runtime": {
            "asset": runtime_archive.name,
            "size": size,
            "sha256": digest,
        },
        "wheels": wheels,
    }
    return {
        "target": target,
        "runtime_archive": runtime_archive,
        "wheels_dir": wheels_dir,
        "upstream_dir": upstream,
    }


class LicenseMirrorTests(unittest.TestCase):
    def build(self, root: Path, fixture: dict, destination: Path | None = None) -> dict:
        dest = destination or root / "out"
        dest.mkdir(exist_ok=True)
        return build_license_mirror(destination=dest, **fixture)

    def test_valid_mirror_has_expected_files_index_and_notice(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            result = self.build(root, fixture)
            dest = root / "out"
            files = sorted(p for p in (dest / "licenses").rglob("*") if p.is_file())
            self.assertEqual(len(files), 55)  # 54 mirrored texts plus INDEX.json
            self.assertTrue((dest / "licenses/INDEX.json").is_file())
            self.assertEqual(len(result["entries"]), 54)
            self.assertEqual(len(result["in_place_duplicates"]), 20)
            self.assertEqual(result["entries"][0]["category"], "runtime-provider-component-license")
            # In-place pip vendor copies are verified but not mirrored a third time.
            mirrors = [e["mirror_path"] for e in result["entries"]]
            self.assertEqual(len(mirrors), len(set(mirrors)))
            self.assertFalse(any(
                item.startswith("licenses/runtime/python/") or "site-packages" in item
                for item in mirrors
            ))
            self.assertTrue(any("runtime/pip/src/pip/_vendor/v00/LICENSE" in item
                                for item in mirrors))
            index = json.loads((dest / "licenses/INDEX.json").read_text(encoding="utf-8"))
            self.assertEqual(len(index["entries"]), 54)
            self.assertEqual(index["target"], "linux-x64")
            self.assertEqual(index["upstream"]["commit"],
                             "e71e6429170678ded6b7c5033cb9a71254df6260")
            self.assertIn("not legal advice", render_notices(index).lower())

    def test_tampered_runtime_or_wheel_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            fixture["runtime_archive"].write_bytes(fixture["runtime_archive"].read_bytes() + b"x")
            with self.assertRaises(LicenseError):
                self.build(root, fixture)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            wheel = fixture["wheels_dir"] / WHEELS[0][1]
            wheel.write_bytes(wheel.read_bytes() + b"x")
            with self.assertRaises(LicenseError):
                self.build(root, fixture)

    def test_unknown_runtime_license_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root, extra_license=True)
            with self.assertRaises(LicenseError):
                self.build(root, fixture)

    def test_in_place_pip_vendor_mismatch_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root, tamper_vendor=True)
            with self.assertRaises(LicenseError):
                self.build(root, fixture)

    def test_missing_or_extra_wheel_license_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            wheel = fixture["wheels_dir"] / WHEELS[0][1]
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("attrs-26.1.0.dist-info/METADATA", "no license here")
            raw = wheel.read_bytes()
            fixture["target"]["wheels"][0]["size"] = len(raw)
            fixture["target"]["wheels"][0]["sha256"] = _sha(raw)
            with self.assertRaises(LicenseError):
                self.build(root, fixture)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            wheel = fixture["wheels_dir"] / WHEELS[0][1]
            with zipfile.ZipFile(wheel, "a") as archive:
                archive.writestr("attrs-26.1.0.dist-info/licenses/SECOND", "extra")
            raw = wheel.read_bytes()
            fixture["target"]["wheels"][0]["size"] = len(raw)
            fixture["target"]["wheels"][0]["sha256"] = _sha(raw)
            with self.assertRaises(LicenseError):
                self.build(root, fixture)

    def test_upstream_manifest_mismatch_or_extra_file_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            (fixture["upstream_dir"] / "licenses/LICENSE").write_bytes(b"changed\n")
            with self.assertRaises(LicenseError):
                self.build(root, fixture)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            (fixture["upstream_dir"] / "licenses/EXTRA").write_bytes(b"extra\n")
            with self.assertRaises(LicenseError):
                self.build(root, fixture)

    def test_existing_mirror_is_not_overwritten(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = _fixture(root)
            (root / "out/licenses").mkdir(parents=True)
            with self.assertRaises(LicenseError):
                self.build(root, fixture)


class ReviewRecordTests(unittest.TestCase):
    def test_engineering_and_legal_reviews_remain_separate_and_unfilled(self):
        record = (Path(__file__).resolve().parents[1] /
                  'docs/license-review-record-v0.5.md').read_text(encoding='utf-8')
        for token in (
            '个人学习项目',
            '不要求正式签核、外部法律意见或法律复核作为发布阻塞项',
            '工程复核 `engineering_review` | **可选，当前未填写**',
            '法律复核 `legal_review` | **NOT_OBTAINED — 未进行**',
            '`third_party_notices_complete` | **false**',
            '**不作为个人学习项目发布阻塞项**',
            '工程材料整理不等于法律复核',
            '不能由工程测试、AI 或普通发布负责人代签',
            '该记录**不是法律复核结果**',
        ):
            self.assertIn(token, record)
        self.assertNotIn('- [x]', record.lower())
        self.assertNotIn('[x] approved', record.lower())
        for targets in Path(__file__).resolve().parents[1].glob('packaging/platforms/targets.json'):
            self.assertIn('"third_party_notices_complete": false', targets.read_text())


if __name__ == "__main__":
    unittest.main()

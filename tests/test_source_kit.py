"""Offline backup source kit: pinned inputs, deterministic output and tamper checks."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from tools import source_kit


COMMIT = "a" * 40
VERSION = "0.5.0-rc.1"
PAYLOADS = {
    "alpha-1.tar.gz": b"alpha source bytes\n",
    "beta-2.tar.xz": b"beta source bytes\nsecond line\n",
    "gamma-3.tar.gz": b"gamma source bytes\n",
}


def _pins():
    return tuple(
        dict(name=name, size=len(data),
             sha256=hashlib.sha256(data).hexdigest(),
             origin=f"https://example.invalid/{name}",
             purpose=f"fixture {name}", license_notice="fixture notice")
        for name, data in PAYLOADS.items()
    )


def _inputs(root: Path, pins=()) -> Path:
    directory = root / "inputs"
    directory.mkdir()
    for pin in pins or _pins():
        (directory / pin["name"]).write_bytes(PAYLOADS[pin["name"]])
    return directory


def _tree(archive: Path) -> dict[str, bytes]:
    tree = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile():
                tree[member.name] = tar.extractfile(member).read()
    return tree


def _write(archive: Path, tree: dict[str, bytes], dirs=(), uname="") -> Path:
    prefix = source_kit.KIT_TOP
    with archive.open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for directory in (prefix, *[f"{prefix}/{d}" for d in dirs]):
                    info = tarfile.TarInfo(directory)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    tar.addfile(info)
                for name, data in tree.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = 0o644
                    info.uname = info.gname = uname
                    tar.addfile(info, io.BytesIO(data))
    return archive


class SourceKitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = _inputs(self.root, _pins())

    def build(self, *, out="out", pins=None, version=VERSION, commit=COMMIT, inputs=None):
        return source_kit.build_source_kit(
            inputs_dir=inputs or self.inputs, out_dir=self.root / out,
            version=version, source_commit=commit, pins=pins if pins is not None else _pins(),
        )

    def check(self, archive, **kwargs):
        return source_kit.check_source_kit(archive, pins=_pins(), **kwargs)

    def test_build_is_deterministic_self_contained_and_checks(self):
        first = self.build(out="one")
        second = self.build(out="two")
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual(first["size"], second["size"])
        a, b = Path(first["archive"]), Path(second["archive"])
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertEqual(Path(first["sidecar"]).read_text(),
                         f"{first['sha256']}  {a.name}\n")
        with tarfile.open(a, "r:gz") as tar:
            self.assertEqual(tar.getnames(), [
                source_kit.KIT_TOP, f"{source_kit.KIT_TOP}/README.txt",
                f"{source_kit.KIT_TOP}/SOURCES.json", f"{source_kit.KIT_TOP}/SHA256SUMS",
                f"{source_kit.KIT_TOP}/sources", *[f"{source_kit.KIT_TOP}/sources/{n}"
                                                   for n in PAYLOADS],
            ])
            for member in tar.getmembers():
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.mtime, 0)
                self.assertFalse(member.issym() or member.islnk())
        checked = self.check(a, expected_version=VERSION,
                             expected_source_commit=COMMIT,
                             expected_sha256=first["sha256"])
        self.assertTrue(checked["success"], checked)
        self.assertEqual(checked["sources"], len(PAYLOADS))
        self.assertEqual(checked["source_bytes"], sum(map(len, PAYLOADS.values())))
        tree = _tree(a)
        manifest = json.loads(tree[f"{source_kit.KIT_TOP}/SOURCES.json"])
        self.assertEqual(manifest["project_source"]["commit"], COMMIT)
        self.assertEqual(manifest["review_status"], "pending")
        for pin in _pins():
            self.assertEqual(tree[f"{source_kit.KIT_TOP}/sources/{pin['name']}"],
                             PAYLOADS[pin["name"]])

    def test_rejects_missing_symlink_wrong_size_hash_and_invalid_metadata(self):
        pins = _pins()
        for mutated, message in (
                (dict(pins[0], sha256="0" * 64), "source hash"),
                (dict(pins[0], size=999), "source size"),
                (dict(pins[0], name="other.tar.gz"), "missing source"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                inputs = _inputs(root, _pins())
                with self.assertRaisesRegex(source_kit.SourceKitError, message):
                    source_kit.build_source_kit(
                        inputs_dir=inputs, out_dir=root / "out", version=VERSION,
                        source_commit=COMMIT, pins=[mutated, *pins[1:]])
                self.assertFalse((root / "out").exists())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = _inputs(root)
            (inputs / pins[0]["name"]).unlink()
            (inputs / pins[0]["name"]).symlink_to(root / "outside")
            with self.assertRaisesRegex(source_kit.SourceKitError, "regular"):
                source_kit.build_source_kit(
                    inputs_dir=inputs, out_dir=root / "out", version=VERSION,
                    source_commit=COMMIT, pins=pins)
            self.assertFalse((root / "out").exists())
        for kwargs, message in (({"version": "0.5.0 bad"}, "version"),
                                ({"commit": "HEAD"}, "commit")):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                inputs = _inputs(root)
                with self.assertRaisesRegex(source_kit.SourceKitError, message):
                    source_kit.build_source_kit(
                        inputs_dir=inputs, out_dir=root / "out",
                        version=kwargs.get("version", VERSION),
                        source_commit=kwargs.get("commit", COMMIT), pins=pins)

    def test_refuses_to_overwrite_and_can_rebuild_after_explicit_cleanup(self):
        first = self.build()
        path = Path(first["archive"])
        before = path.read_bytes()
        with self.assertRaisesRegex(source_kit.SourceKitError, "already exists"):
            self.build()
        self.assertEqual(path.read_bytes(), before)

    def test_check_rejects_changed_source_even_with_recomputed_checksums(self):
        built = self.build()
        tree = _tree(Path(built["archive"]))
        prefix = source_kit.KIT_TOP
        source_name = f"{prefix}/sources/{_pins()[0]['name']}"
        tree[source_name] = b"tampered\n"
        lines = []
        for name in sorted(tree):
            rel = name.removeprefix(prefix + "/")
            if rel != "SHA256SUMS":
                lines.append(f"{hashlib.sha256(tree[name]).hexdigest()}  {rel}")
        tree[f"{prefix}/SHA256SUMS"] = ("\n".join(sorted(lines)) + "\n").encode()
        tampered = _write(self.root / "tampered.tar.gz", tree, dirs=("sources",))
        result = self.check(tampered)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "SOURCE_HASH_MISMATCH")

    def test_check_rejects_rehashed_manifest_and_extra_or_outside_members(self):
        built = self.build()
        tree = _tree(Path(built["archive"]))
        prefix = source_kit.KIT_TOP
        manifest_path = f"{prefix}/SOURCES.json"
        manifest = json.loads(tree[manifest_path])
        manifest["version"] = "0.5.0"
        tree[manifest_path] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        lines = [f"{hashlib.sha256(data).hexdigest()}  {name.removeprefix(prefix + '/')}"
                 for name, data in sorted(tree.items())
                 if not name.endswith("/SHA256SUMS")]
        tree[f"{prefix}/SHA256SUMS"] = ("\n".join(sorted(lines)) + "\n").encode()
        changed = _write(self.root / "manifest.tar.gz", tree, dirs=("sources",))
        result = self.check(changed, expected_version=VERSION)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "VERSION_MISMATCH")
        extra = dict(tree, **{f"{prefix}/extra.txt": b"unexpected\n"})
        changed = _write(self.root / "extra.tar.gz", extra, dirs=("sources",))
        result = self.check(changed)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "ARCHIVE_INVALID")
        outside = dict(tree, **{"../outside.txt": b"bad\n"})
        changed = _write(self.root / "outside.tar.gz", outside, dirs=("sources",))
        result = self.check(changed)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "ARCHIVE_INVALID")

    def test_check_rejects_outer_hash_mismatch_and_wrong_commit(self):
        built = self.build()
        archive = Path(built["archive"])
        result = self.check(archive, expected_sha256="0" * 64)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "SHA256_MISMATCH")
        for kw, code in (({"expected_version": "0.5.0"}, "VERSION_MISMATCH"),
                         ({"expected_source_commit": "b" * 40}, "SOURCE_COMMIT_MISMATCH")):
            result = self.check(archive, **kw)
            self.assertFalse(result["success"], result)
            self.assertEqual(result["errors"][0]["code"], code)

    def test_check_rejects_symlink_member_and_missing_document(self):
        built = self.build()
        prefix = source_kit.KIT_TOP
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for name in (prefix, f"{prefix}/README.txt"):
                info = tarfile.TarInfo(name)
                if name == prefix:
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:
                    info.size = 1
                    tar.addfile(info, io.BytesIO(b"x"))
            link = tarfile.TarInfo(f"{prefix}/sources")
            link.type = tarfile.SYMTYPE
            link.linkname = "/tmp"
            tar.addfile(link)
        path = self.root / "link.tar.gz"
        path.write_bytes(raw.getvalue())
        result = self.check(path)
        self.assertFalse(result["success"], result)
        self.assertIn(result["errors"][0]["code"], ("ARCHIVE_INVALID", "KIT_INVALID"))
        self.assertFalse(self.check(self.root / "missing.tar.gz")["success"])

    def test_validation_without_sidecar_rejects_truncated_or_trailing_gzip(self):
        built = self.build()
        original = Path(built["archive"]).read_bytes()
        for name, data in (("truncated.tar.gz", original[:-8]),
                           ("trailing.tar.gz", original + b"garbage")):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(data)
                result = self.check(path, expected_version=VERSION,
                                    expected_source_commit=COMMIT)
                self.assertFalse(result["success"], result)
                self.assertEqual(result["errors"][0]["code"], "ARCHIVE_INVALID")

    def test_check_rejects_noncanonical_owner_names(self):
        built = self.build()
        tree = _tree(Path(built["archive"]))
        changed = _write(self.root / "named-owner.tar.gz", tree,
                         dirs=("sources",), uname="root")
        result = self.check(changed)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["errors"][0]["code"], "ARCHIVE_INVALID")

    def test_one_shot_pin_iterator_is_consumed_once(self):
        result = self.build(pins=iter(_pins()))
        self.assertTrue(result["success"], result)
        self.assertEqual(result["sources"], len(PAYLOADS))


if __name__ == "__main__":
    unittest.main()

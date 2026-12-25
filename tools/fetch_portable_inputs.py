#!/usr/bin/env python3
"""Fetch and verify the fixed Linux runtime and wheel inputs for one target."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

try:
    from .source_kit import SOURCE_PINS
except ImportError:  # executed as tools/fetch_portable_inputs.py
    from source_kit import SOURCE_PINS


ROOT = Path(__file__).resolve().parents[1]
TARGETS = ROOT / "packaging/platforms/targets.json"
ALLOWED = ("linux-arm64", "linux-x64")
RUNTIME_PREFIX = (
    "https://github.com/astral-sh/python-build-standalone/"
    "releases/download/20261215/"
)
WHEEL_PREFIX = "https://files.pythonhosted.org/packages/"
SOURCE_ORIGINS = frozenset(pin["origin"] for pin in SOURCE_PINS)


def fetch(url: str, destination: Path, size: int, sha256: str) -> None:
    if not isinstance(size, int) or size <= 0 or len(sha256) != 64:
        raise ValueError("invalid pinned size or sha256")
    if not (url.startswith(RUNTIME_PREFIX) or url.startswith(WHEEL_PREFIX)
            or url in SOURCE_ORIGINS):
        raise ValueError(f"unexpected download URL: {url}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        data = destination.read_bytes()
        if len(data) == size and hashlib.sha256(data).hexdigest() == sha256:
            return
        raise ValueError(f"existing file does not match pinned digest: {destination}")
    last_error: Exception | None = None
    for attempt in range(1, 4):
        request = urllib.request.Request(
            url, headers={"User-Agent": "report-to-crash-verify-portable-build/0.5"}
        )
        try:
            digest = hashlib.sha256()
            total = 0
            with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > size:
                        raise ValueError(f"download exceeded pinned size: {url}")
                    digest.update(chunk)
                    output.write(chunk)
            if total != size or digest.hexdigest() != sha256:
                raise ValueError(f"download size/digest mismatch: {url}")
            return
        except (OSError, urllib.error.URLError, ValueError) as exc:
            last_error = exc
            if destination.exists():
                destination.unlink()
            if attempt < 3:
                time.sleep(2 * attempt)
    raise RuntimeError(f"download failed after retries: {last_error}")


def fetch_sources(destination: Path) -> list[str]:
    """Fetch every pinned third-party source snapshot without executing it."""
    destination = Path(destination)
    names = []
    for pin in SOURCE_PINS:
        fetch(pin["origin"], destination / pin["name"], pin["size"], pin["sha256"])
        names.append(pin["name"])
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=ALLOWED)
    parser.add_argument("--dest", type=Path)
    parser.add_argument("--sources-dest", type=Path,
                        help="fetch all pinned source backup inputs into this directory")
    args = parser.parse_args(argv)
    if (args.target is None) != (args.dest is None):
        parser.error("--target and --dest must be supplied together")
    if args.target is None and args.sources_dest is None:
        parser.error("supply --target/--dest or --sources-dest")
    try:
        result = {"success": True}
        if args.target is not None:
            document = json.loads(TARGETS.read_text(encoding="utf-8"))
            if document.get("product") != "report-to-crash-verify":
                raise ValueError("unexpected targets document")
            targets = {item.get("id"): item for item in document.get("targets", [])}
            if set(targets) != set(ALLOWED):
                raise ValueError("targets document is not the Linux-only set")
            target = targets[args.target]
            if target.get("os") != "linux" or target.get("arch") not in ("arm64", "x64"):
                raise ValueError("unsupported target")
            dest = args.dest.resolve()
            runtime = target["runtime"]
            runtime_path = dest / "runtime" / runtime["asset"]
            fetch(runtime["url"], runtime_path, runtime["size"], runtime["sha256"])
            wheels = []
            wheel_dir = dest / "wheels"
            for wheel in target["wheels"]:
                path = wheel_dir / wheel["filename"]
                fetch(wheel["url"], path, wheel["size"], wheel["sha256"])
                wheels.append(wheel["filename"])
            if len(wheels) != 6:
                raise ValueError("expected six locked wheels")
            result.update(
                target=args.target,
                runtime_archive=str(runtime_path),
                wheels_dir=str(wheel_dir),
                wheel_count=len(wheels),
            )
        if args.sources_dest is not None:
            sources_dir = args.sources_dest.resolve()
            source_files = fetch_sources(sources_dir)
            result.update(
                sources_dir=str(sources_dir),
                source_count=len(source_files),
                source_files=source_files,
                source_bytes=sum(pin["size"] for pin in SOURCE_PINS),
            )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError) as exc:
        print(json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

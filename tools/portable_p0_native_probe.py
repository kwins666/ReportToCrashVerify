#!/usr/bin/env python3
"""Run the opt-in P0 portable-runtime probe on a native Linux x64 target.

The workflow/runner downloads only fixed, hash-pinned runtime and wheel inputs
from packaging/platforms/targets.json into a scratch directory, installs the
wheels with the bundled interpreter using the committed lock, and exercises
the CLI without writing to the repository or a real user home. It records
evidence deterministically and fails on any mismatch; it is not a release
packaging tool and does not create tags or releases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from typing import Any
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
TARGETS_FILE = ROOT / "packaging/platforms/targets.json"
LOCKS_DIR = ROOT / "packaging/runtime/locks"
SKILL_SOURCE = ROOT / "skills/report-to-crash-verify"
ALLOWED_TARGETS = ("linux-x64",)
SKILL_ENTRIES = (
    "SKILL.md", "LICENSE", "NOTICE", "agents", "config",
    "references", "schemas", "scripts", "templates",
)
EXPECTED_VERSION = "0.5.0-rc.1"
MARKER = f"证据裁决库 v{EXPECTED_VERSION}"


class ProbeError(RuntimeError):
    """An input, host, execution or evidence invariant did not hold."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_target_plan(target_id: str) -> dict[str, Any]:
    if target_id not in ALLOWED_TARGETS:
        raise ProbeError(f"target is not enabled for this native x64 probe: {target_id}")
    document = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
    if document.get("schema_version") != 1:
        raise ProbeError("unsupported targets document schema")
    by_id = {item["id"]: item for item in document.get("targets", [])}
    if target_id not in by_id:
        raise ProbeError(f"target not found in targets.json: {target_id}")
    target = by_id[target_id]
    lock = LOCKS_DIR / f"{target_id}.txt"
    if not lock.is_file():
        raise ProbeError(f"missing lock file: {lock}")
    wheels = []
    for wheel in target.get("wheels", []):
        for field in ("name", "version", "filename", "url", "size", "sha256"):
            if field not in wheel:
                raise ProbeError(f"wheel metadata missing {field}")
        if not wheel["url"].startswith("https://") or not wheel["filename"].endswith(".whl"):
            raise ProbeError("invalid wheel metadata")
        wheels.append(dict(wheel))
    runtime = target.get("runtime", {})
    for field in ("asset", "url", "size", "sha256", "python_executable"):
        if field not in runtime:
            raise ProbeError(f"runtime metadata missing {field}")
    if runtime["python_executable"] != "python/bin/python3.14":
        raise ProbeError("unexpected bundled interpreter path")
    expected_asset = (
        f"cpython-3.14.11+20261215-{target['triple']}-install_only.tar.gz"
    )
    if runtime["asset"] != expected_asset:
        raise ProbeError("runtime asset does not match target triple")
    return {"target": target, "lock": lock, "wheels": wheels}


def require_native_host(target: dict[str, Any]) -> None:
    system = platform.system().lower()
    machine = platform.machine().lower()
    normalized = {
        "x86_64": "x64",
        "amd64": "x64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }.get(machine, machine)
    if (target["os"], target["arch"]) != (system, normalized):
        raise ProbeError(
            f"host {system}/{machine} does not match target "
            f"{target['os']}/{target['arch']}; refusing emulation"
        )


def download_verified(url: str, destination: Path, size: int, expected_sha: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    last_error: Exception | None = None
    for attempt in range(1, 4):
        request = urllib.request.Request(
            url, headers={"User-Agent": "report-to-crash-verify-p0-native-probe/0.1"}
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response, destination.open("wb") as out:
                digest = hashlib.sha256()
                total = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > size:
                        raise ProbeError(f"download exceeded expected size: {url}")
                    out.write(chunk)
                    digest.update(chunk)
            if total != size or digest.hexdigest() != expected_sha:
                raise ProbeError(f"download digest/size mismatch: {url}")
            return
        except (OSError, urllib.error.URLError, ProbeError) as exc:
            last_error = exc
            if destination.exists():
                destination.unlink()
            if attempt < 3:
                time.sleep(2 * attempt)
    raise ProbeError(f"download failed after retries: {url}: {last_error}")


def safe_extract_runtime(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as handle:
        for member in handle.getmembers():
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise ProbeError(f"unsafe archive member: {name}")
            if not (member.isfile() or member.isdir() or member.issym()):
                raise ProbeError(f"unsupported archive member type: {name}")
            if member.issym():
                resolved = Path(name).parent / member.linkname
                normalized = Path(os.path.normpath(resolved.as_posix()))
                if normalized.is_absolute() or ".." in normalized.parts:
                    raise ProbeError(f"unsafe archive symlink: {name}")
        handle.extractall(destination, filter="data")
    if not (destination / "python/bin/python3.14").is_file():
        raise ProbeError("runtime archive did not produce python/bin/python3.14")


def copy_skill(destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for entry in SKILL_ENTRIES:
        source = SKILL_SOURCE / entry
        target = destination / entry
        if source.is_dir():
            shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(source, target)


def clean_env(tmp: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp),
        "TMPDIR": str(tmp),
        "LC_ALL": "C",
        "PIP_CACHE_DIR": str(tmp / "pip-cache"),
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }


def run_bundled(command: list[str], *, cwd: Path, tmp: Path, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    tmp.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        command, cwd=str(cwd), env=clean_env(tmp), capture_output=True, text=True,
        timeout=timeout, check=False,
    )


def tree_snapshot(root: Path) -> dict[str, Any]:
    entries: dict[str, Any] = {}
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in sorted(dirs + files):
            path = Path(base) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                entries[relative] = ["L", os.readlink(path)]
            elif path.is_dir():
                entries[relative] = ["D"]
            else:
                size = path.stat().st_size
                entries[relative] = ["F", size, sha256_file(path)]
    canonical = json.dumps(entries, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {"entries": len(entries), "sha256": sha256_bytes(canonical.encode("utf-8"))}


def make_readonly(root: Path) -> None:
    all_paths = []
    for base, dirs, files in os.walk(root, followlinks=False):
        all_paths.extend(Path(base) / name for name in dirs + files)
    for path in all_paths:
        if path.is_symlink() or path.is_dir():
            continue
        os.chmod(path, stat.S_IMODE(path.stat().st_mode) & ~0o222)
    for path in sorted((p for p in all_paths if p.is_dir() and not p.is_symlink()), key=lambda p: len(p.parts), reverse=True):
        os.chmod(path, stat.S_IMODE(path.stat().st_mode) & ~0o222)
    os.chmod(root, stat.S_IMODE(root.stat().st_mode) & ~0o222)


def restore_writable(root: Path) -> None:
    if not root.exists():
        return
    for base, dirs, files in os.walk(root, followlinks=False):
        os.chmod(base, stat.S_IMODE(os.stat(base).st_mode) | 0o200)
        for name in files:
            path = Path(base) / name
            if not path.is_symlink():
                os.chmod(path, stat.S_IMODE(path.stat().st_mode) | 0o200)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=ALLOWED_TARGETS)
    parser.add_argument("--output", type=Path, help="directory for downloaded inputs and evidence")
    parser.add_argument("--check-only", action="store_true", help="validate target/lock metadata without host check or downloads")
    args = parser.parse_args(argv)
    try:
        plan = load_target_plan(args.target)
    except (OSError, KeyError, TypeError, ValueError, ProbeError) as exc:
        print(json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    summary = {
        "target": args.target,
        "lock": str(plan["lock"].relative_to(ROOT)),
        "runtime_asset": plan["target"]["runtime"]["asset"],
        "runtime_sha256": plan["target"]["runtime"]["sha256"],
        "wheel_count": len(plan["wheels"]),
        "host": {"system": platform.system().lower(), "machine": platform.machine().lower()},
    }
    if args.check_only:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required unless --check-only is used")
    output = args.output.resolve()
    if output == ROOT or ROOT in output.parents:
        parser.error("--output must be outside the repository")
    output.mkdir(parents=True, exist_ok=True)
    evidence_path = output / f"{args.target}-evidence.json"
    evidence: dict[str, Any] = {
        "target": args.target,
        "success": False,
        "checks": [],
        "host": summary["host"],
        "git_sha": os.environ.get("GITHUB_SHA"),
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "runner_name": os.environ.get("RUNNER_NAME"),
    }
    scratch = output / "scratch"
    staged_program: Path | None = None
    if scratch.exists():
        shutil.rmtree(scratch)
    try:
        require_native_host(plan["target"])
        scratch.mkdir(parents=True)
        downloads = scratch / "downloads"
        runtime_archive = downloads / plan["target"]["runtime"]["asset"]
        runtime = plan["target"]["runtime"]
        download_verified(runtime["url"], runtime_archive, runtime["size"], runtime["sha256"])
        evidence["runtime_download"] = {"size": runtime_archive.stat().st_size, "sha256": sha256_file(runtime_archive)}
        evidence["checks"].append({"name": "runtime_download", "ok": True})
        wheel_dir = scratch / "wheels"
        wheel_dir.mkdir(parents=True)
        for wheel in plan["wheels"]:
            target = wheel_dir / wheel["filename"]
            download_verified(wheel["url"], target, wheel["size"], wheel["sha256"])
        evidence["wheel_download"] = {"count": len(plan["wheels"]), "dir": str(wheel_dir)}
        evidence["checks"].append({"name": "wheel_downloads", "ok": True})

        staged_program = scratch / "stage" / "report-to-crash-verify"
        copy_skill(staged_program)
        safe_extract_runtime(runtime_archive, staged_program / "runtime")
        python = staged_program / "runtime/python/bin/python3.14"
        entry = staged_program / "scripts/rtc.py"
        if not python.is_file():
            raise ProbeError("bundled interpreter is missing after extraction")

        site_result = run_bundled([str(python), "-I", "-B", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], cwd=scratch, tmp=scratch / "tmp-pip")
        if site_result.returncode != 0:
            raise ProbeError(f"cannot determine bundled site-packages: {site_result.stderr}")
        site_packages = Path(site_result.stdout.strip()).resolve()
        if not site_packages.is_relative_to((staged_program / "runtime").resolve()):
            raise ProbeError("bundled site-packages escaped runtime")
        site_packages.mkdir(parents=True, exist_ok=True)
        install = run_bundled([
            str(python), "-m", "pip", "install", "--no-index", "--only-binary=:all:",
            "--require-hashes", "--no-compile", "--find-links", str(wheel_dir),
            "--target", str(site_packages), "-r", str(plan["lock"]),
        ], cwd=scratch, tmp=scratch / "tmp-pip", timeout=240)
        evidence["install"] = {
            "returncode": install.returncode, "stderr": install.stderr[-1000:],
            "stdout_tail": install.stdout[-1000:],
        }
        if install.returncode != 0 or install.stderr:
            raise ProbeError("bundled pip lock installation failed")
        evidence["checks"].append({"name": "lock_install", "ok": True})
        imported = run_bundled([
            str(python), "-I", "-B", "-c",
            "import json,platform,importlib.metadata as m,jsonschema,yaml,rpds; "
            "print(json.dumps({'python':platform.python_version(),'machine':platform.machine(),"
            "'system':platform.system(),'versions':{n:m.version(n) for n in "
            "('attrs','jsonschema','jsonschema-specifications','PyYAML','referencing','rpds-py')},"
            "'yaml_with_libyaml':yaml.__with_libyaml__}))",
        ], cwd=scratch, tmp=scratch / "tmp-pip")
        if imported.returncode != 0:
            raise ProbeError(f"bundled dependency import failed: {imported.stderr}")
        evidence["runtime_imports"] = json.loads(imported.stdout)
        evidence["checks"].append({"name": "runtime_imports", "ok": True})

        sys.path.insert(0, str(ROOT))
        from tools.probe_portable import invoke

        outside = scratch / "outside cwd"
        project = scratch / "项目 空格 中文"
        out_dir = scratch / "输出 空格 中文"
        for directory in (outside, project, out_dir):
            directory.mkdir(parents=True)

        def call(name: str, arguments: list[str], *, expect_rc: int = 0, active_python: Path = python, active_entry: Path = entry, cwd_path: Path = outside) -> dict[str, Any]:
            result = invoke(active_python, active_entry, cwd_path, arguments)
            record: dict[str, Any] = {"name": name, "rc": result.returncode, "stderr": result.stderr}
            if result.stdout:
                try:
                    reply = json.loads(result.stdout)
                    record["success"] = reply.get("success")
                    record["run_id"] = reply.get("run_id")
                    record["errors"] = reply.get("errors")
                except json.JSONDecodeError as exc:
                    raise ProbeError(f"{name}: non-JSON output: {exc}") from exc
            else:
                reply = {}
            evidence.setdefault("calls", []).append(record)
            if result.returncode != expect_rc or result.stderr:
                raise ProbeError(f"{name}: rc={result.returncode}, stderr={result.stderr!r}")
            if expect_rc == 0 and not reply.get("success"):
                raise ProbeError(f"{name}: unsuccessful JSON")
            if expect_rc != 0 and reply.get("success"):
                raise ProbeError(f"{name}: expected failure JSON")
            return reply

        invalid = call("invalid_arguments", ["--invalid-portable-probe"], expect_rc=2)
        if invalid.get("errors", [{}])[0].get("code") != "BAD_ARGUMENTS":
            raise ProbeError("invalid args did not report BAD_ARGUMENTS")
        if list(outside.iterdir()):
            raise ProbeError("invalid args wrote to cwd")
        evidence["checks"].append({"name": "invalid_arguments", "ok": True})

        base = ["--project", str(project), "--output", str(out_dir)]
        init = call("init", ["init", *base])
        run_id = init["run_id"]
        if not run_id or init["data"].get("versions", {}).get("rtc") != EXPECTED_VERSION:
            raise ProbeError("init did not record expected versions/run_id")
        status = call("status", ["status", *base, "--run", run_id])
        if status["run_id"] != run_id:
            raise ProbeError("status returned a different run")
        report_args = ["report", *base, "--run", run_id, "--locale", "zh-CN"]
        first_report = call("report_zh_first", report_args)
        localized_ref = first_report["data"]["localized_artifacts"][0]
        if localized_ref != "reports/summary.zh-CN.html":
            raise ProbeError("unexpected localized report path")
        html_path = out_dir / "runs" / run_id / localized_ref
        html_bytes = html_path.read_bytes()
        html_hash = sha256_bytes(html_bytes)
        if MARKER not in html_bytes.decode("utf-8"):
            raise ProbeError("Chinese report heading missing")
        second_report = call("report_zh_second", report_args)
        if second_report["data"]["changed"] is not False or sha256_file(html_path) != html_hash:
            raise ProbeError("repeat report was not byte-stable")
        validate = call("validate", ["validate", *base, "--run", run_id])
        if not validate["data"].get("valid") or validate["data"].get("errors"):
            raise ProbeError("validate did not pass")
        if len(validate["data"].get("checks", [])) != 27:
            raise ProbeError("unexpected validate check count")
        if list(outside.iterdir()):
            raise ProbeError("normal run wrote to cwd")
        run_tree_before = tree_snapshot(out_dir / "runs" / run_id)
        evidence["first_run"] = {"run_id": run_id, "html_sha256": html_hash, "html_bytes": len(html_bytes), "validate_checks": 27, "run_tree": run_tree_before}
        evidence["checks"].append({"name": "core_flow", "ok": True})

        # Relocate the complete staged tree and reuse the same run/output.
        moved_program = scratch / "迁移 后 中文 空格" / "report-to-crash-verify"
        moved_program.parent.mkdir(parents=True)
        shutil.move(str(staged_program), str(moved_program))
        staged_program = moved_program
        python = moved_program / "runtime/python/bin/python3.14"
        entry = moved_program / "scripts/rtc.py"
        moved_status = call("moved_status", ["status", *base, "--run", run_id], active_python=python, active_entry=entry)
        moved_report = call("moved_report_zh", report_args, active_python=python, active_entry=entry)
        moved_validate = call("moved_validate", ["validate", *base, "--run", run_id], active_python=python, active_entry=entry)
        if moved_status["run_id"] != run_id or moved_report["data"]["changed"] is not False or not moved_validate["data"].get("valid") or sha256_file(out_dir / "runs" / run_id / localized_ref) != html_hash:
            raise ProbeError("moved tree failed to reuse the same run or changed report bytes")
        if tree_snapshot(out_dir / "runs" / run_id)["sha256"] != run_tree_before["sha256"]:
            raise ProbeError("run tree changed after relocation")
        evidence["checks"].append({"name": "relocation", "ok": True})

        # Read-only program tree and cwd: invalid args and a fresh run must not write to them.
        readonly_cwd = scratch / "只读 cwd"
        readonly_project = scratch / "只读项目"
        readonly_out = scratch / "只读运行输出"
        for directory in (readonly_cwd, readonly_project, readonly_out):
            directory.mkdir(parents=True)
        make_readonly(moved_program)
        make_readonly(readonly_cwd)
        program_before = tree_snapshot(moved_program)
        call("readonly_invalid_arguments", ["--invalid-portable-probe"], expect_rc=2, active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        ro_base = ["--project", str(readonly_project), "--output", str(readonly_out)]
        ro_init = call("readonly_init", ["init", *ro_base], active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        ro_run = ro_init["run_id"]
        call("readonly_status", ["status", *ro_base, "--run", ro_run], active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        ro_report_args = ["report", *ro_base, "--run", ro_run, "--locale", "zh-CN"]
        ro_report = call("readonly_report_zh", ro_report_args, active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        ro_html = readonly_out / "runs" / ro_run / ro_report["data"]["localized_artifacts"][0]
        ro_hash = sha256_file(ro_html)
        ro_second = call("readonly_report_zh_second", ro_report_args, active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        ro_validate = call("readonly_validate", ["validate", *ro_base, "--run", ro_run], active_python=python, active_entry=entry, cwd_path=readonly_cwd)
        if ro_second["data"]["changed"] is not False or sha256_file(ro_html) != ro_hash or not ro_validate["data"].get("valid") or list(readonly_cwd.iterdir()):
            raise ProbeError("read-only fresh run failed invariants")
        program_after = tree_snapshot(moved_program)
        if program_before["sha256"] != program_after["sha256"]:
            raise ProbeError("program tree changed during read-only probe")
        evidence["readonly"] = {"run_id": ro_run, "html_sha256": ro_hash, "program_tree_entries": program_after["entries"], "program_tree_sha256": program_after["sha256"]}
        evidence["checks"].append({"name": "readonly_program_and_cwd", "ok": True})

        # Read-only output directory: CLI must fail with IO_ERROR, no fallback or writes.
        bad_project = scratch / "只读输出项目"
        bad_out = scratch / "输出只读"
        bad_cwd = scratch / "外部只读 cwd"
        for directory in (bad_project, bad_out, bad_cwd):
            directory.mkdir(parents=True)
        os.chmod(bad_out, 0o555)
        os.chmod(bad_cwd, 0o555)
        before_bad = list(bad_cwd.iterdir())
        bad = call("readonly_output_init", ["init", "--project", str(bad_project), "--output", str(bad_out)], expect_rc=4, active_python=python, active_entry=entry, cwd_path=bad_cwd)
        if bad.get("errors", [{}])[0].get("code") != "IO_ERROR" or list(bad_out.iterdir()) != [] or list(bad_cwd.iterdir()) != before_bad:
            raise ProbeError("read-only output did not fail with IO_ERROR cleanly")
        restore_writable(bad_out)
        restore_writable(bad_cwd)
        evidence["checks"].append({"name": "readonly_output_failure", "ok": True})
        evidence["success"] = True
        print(json.dumps({"success": True, "target": args.target, "evidence": str(evidence_path), "checks": [c["name"] for c in evidence["checks"]]}, ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001 - preserve the original failure in evidence
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps({"success": False, "target": args.target, "error": evidence["error"]}, ensure_ascii=False))
        return 1
    finally:
        if staged_program is not None:
            try:
                restore_writable(staged_program)
            except OSError:
                pass
        try:
            evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write evidence: {exc}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())

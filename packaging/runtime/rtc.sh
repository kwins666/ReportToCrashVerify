#!/bin/sh
# Portable launcher for Report-to-Crash-Verify.  Resolve only the package
# bundled with this script; never fall back to a system interpreter.

fail() {
    printf '%s\n' "report-to-crash-verify: $1" >&2
    exit 1
}

case "$0" in
    */*) self=$0 ;;
    *) self=./$0 ;;
esac

if [ -L "$self" ]; then
    fail "launcher path must not be a symbolic link"
fi

bin_dir=${self%/*}
[ -n "$bin_dir" ] || bin_dir=/
bin_dir=$(CDPATH= cd -P -- "$bin_dir" 2>/dev/null && pwd -P) ||
    fail "cannot resolve the bundled skill directory"
root=$(CDPATH= cd -P -- "$bin_dir/.." 2>/dev/null && pwd -P) ||
    fail "cannot resolve the bundled skill directory"

python="$root/runtime/python/bin/python3.14"
entry="$root/scripts/rtc.py"
[ -x "$python" ] || fail "bundled Python runtime is missing or not executable"
[ -f "$entry" ] || fail "bundled CLI entry point is missing"

BOOTSTRAP='
import json, os, platform, runpy, sys
entry = sys.argv[1]
root = os.path.dirname(os.path.dirname(os.path.abspath(entry)))
try:
    with open(os.path.join(root, "portable.json"), encoding="utf-8") as f:
        marker = json.load(f)
    version = open(os.path.join(root, "VERSION"), encoding="utf-8").read().strip()
    system = platform.system().lower()
    machine = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower(), platform.machine().lower())
    valid = (
        isinstance(marker, dict)
        and marker.get("schema_version") == 1
        and marker.get("product") == "report-to-crash-verify"
        and marker.get("version") == version
        and marker.get("target") == f"{system}-{machine}"
    )
except Exception:
    valid = False
if not valid:
    sys.stderr.write("report-to-crash-verify: invalid or incompatible bundled package manifest\n")
    raise SystemExit(1)
sys.argv.pop(0)
sys.path.insert(0, os.path.dirname(sys.argv[0]))
runpy.run_path(sys.argv[0], run_name="__main__")
'

exec "$python" -I -B -c "$BOOTSTRAP" "$entry" "$@"

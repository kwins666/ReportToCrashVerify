#!/bin/sh
# Report-to-Crash-Verify installer wrapper (POSIX sh).
#
# Locates the checkout from this script's own path (not the caller's cwd),
# verifies a Python >= 3.11 bootstrap interpreter, and delegates to the
# standard-library-only installer.  The bootstrap is never modified; runtime
# dependencies are installed only into the isolated ~/.report-to-crash-verify
# runtime.  All arguments are forwarded as quoted positional parameters (no
# eval and no shell interpolation of user data).

set -eu

# Follow any chain of symlinks (absolute or relative, including a link found
# through PATH) before locating the checkout's tools directory.  A symlink
# installed elsewhere must still find tools/install_skill.py in this checkout.
SCRIPT_PATH=$0
HOPS=0
while [ -L "$SCRIPT_PATH" ]; do
    HOPS=$((HOPS + 1))
    if [ "$HOPS" -gt 40 ]; then
        printf '%s\n' 'error: too many symbolic links while resolving the installer wrapper path' >&2
        exit 1
    fi
    LINK_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P) || {
        printf '%s\n' "error: cannot resolve directory of installer wrapper '$SCRIPT_PATH'" >&2
        exit 1
    }
    LINK_TARGET=$(readlink "$SCRIPT_PATH") || {
        printf '%s\n' "error: cannot read installer wrapper symlink '$SCRIPT_PATH'" >&2
        exit 1
    }
    case "$LINK_TARGET" in
        /*) SCRIPT_PATH=$LINK_TARGET ;;
        *) SCRIPT_PATH=$LINK_DIR/$LINK_TARGET ;;
    esac
done
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P)

BOOTSTRAP=${RTC_INSTALL_PYTHON:-}
if [ -z "$BOOTSTRAP" ]; then
    BOOTSTRAP=$(command -v python3 2>/dev/null || true)
fi
if [ -z "$BOOTSTRAP" ]; then
    printf '%s\n' 'error: a Python >= 3.11 bootstrap interpreter is required to run the installer; install python3 or set RTC_INSTALL_PYTHON. uv remains the preferred runtime backend when available on PATH.' >&2
    exit 1
fi
if ! "$BOOTSTRAP" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    printf '%s\n' "error: bootstrap Python '$BOOTSTRAP' is not runnable or is older than 3.11; set RTC_INSTALL_PYTHON to a Python >= 3.11. No system Python was modified." >&2
    exit 1
fi

RTC_INSTALL_PYTHON=$BOOTSTRAP
export RTC_INSTALL_PYTHON
exec "$BOOTSTRAP" -B "$SCRIPT_DIR/tools/install_skill.py" "$@"

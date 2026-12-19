#!/bin/sh
# Report-to-Crash-Verify uninstaller wrapper (POSIX sh).
#
# Removes only the Skill link/copy and runtime recorded as owned and unmodified
# in ~/.report-to-crash-verify/install.json.  User config and project histories
# are preserved.  Arguments are forwarded quoted; nothing is evaluated.

set -eu

# Follow any chain of symlinks (absolute or relative, including a link found
# through PATH) before locating the checkout's tools directory.  A symlink
# installed elsewhere must still find tools/install_skill.py in this checkout.
SCRIPT_PATH=$0
HOPS=0
while [ -L "$SCRIPT_PATH" ]; do
    HOPS=$((HOPS + 1))
    if [ "$HOPS" -gt 40 ]; then
        printf '%s\n' 'error: too many symbolic links while resolving the uninstaller wrapper path' >&2
        exit 1
    fi
    LINK_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P) || {
        printf '%s\n' "error: cannot resolve directory of uninstaller wrapper '$SCRIPT_PATH'" >&2
        exit 1
    }
    LINK_TARGET=$(readlink "$SCRIPT_PATH") || {
        printf '%s\n' "error: cannot read uninstaller wrapper symlink '$SCRIPT_PATH'" >&2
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
    printf '%s\n' 'error: a Python >= 3.11 bootstrap interpreter is required to run the uninstaller; install python3 or set RTC_INSTALL_PYTHON.' >&2
    exit 1
fi
if ! "$BOOTSTRAP" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    printf '%s\n' "error: bootstrap Python '$BOOTSTRAP' is not runnable or is older than 3.11; set RTC_INSTALL_PYTHON to a Python >= 3.11." >&2
    exit 1
fi

RTC_INSTALL_PYTHON=$BOOTSTRAP
export RTC_INSTALL_PYTHON
exec "$BOOTSTRAP" -B "$SCRIPT_DIR/tools/install_skill.py" uninstall "$@"

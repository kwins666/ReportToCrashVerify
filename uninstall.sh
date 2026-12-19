#!/bin/sh
# Report-to-Crash-Verify uninstaller wrapper (POSIX sh).
#
# Removes only the Skill link/copy and runtime recorded as owned and unmodified
# in ~/.report-to-crash-verify/install.json.  User config and project histories
# are preserved.  Arguments are forwarded quoted; nothing is evaluated.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)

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

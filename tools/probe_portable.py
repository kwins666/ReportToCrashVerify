"""Isolated CLI launch probe for portable-runtime feasibility testing.

Passing the development interpreter verifies the invocation protocol only.
Portable acceptance evidence must come from the interpreter inside the real
candidate package.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
from typing import Sequence


_BOOTSTRAP = (
    'import os,runpy,sys; '
    'sys.argv.pop(0); '
    'sys.path.insert(0,os.path.dirname(sys.argv[0])); '
    'runpy.run_path(sys.argv[0],run_name="__main__")'
)


def invoke(
    python: Path,
    entry: Path,
    cwd: Path,
    args: Sequence[str],
) -> subprocess.CompletedProcess[str]:
    """Run an absolute interpreter and script from an unrelated, isolated cwd.

    All three paths must be absolute. Preserve interpreter symlinks so a venv
    or staged runtime keeps its own prefix. No PATH lookup, inherited
    environment, user site, or automatic dependency installation is allowed.
    A missing interpreter raises before launch; a missing script is reported
    by the interpreter as a failed CompletedProcess.
    """
    python, entry, cwd = Path(python), Path(entry), Path(cwd)
    if not all(path.is_absolute() for path in (python, entry, cwd)):
        raise ValueError('python, entry and cwd must be absolute paths')
    env = dict(HOME=str(cwd), PATH='/nonexistent', PYTHONHOME='/invalid',
               PYTHONPATH='/invalid', LC_ALL='C')
    return subprocess.run(
        [os.fspath(python), '-I', '-B', '-c', _BOOTSTRAP,
         os.fspath(entry), *args],
        cwd=os.fspath(cwd), env=env, capture_output=True, text=True, timeout=30,
        check=False,
    )

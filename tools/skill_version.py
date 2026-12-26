"""Check the packaged CLI version without importing or executing the Skill."""

import ast
from pathlib import Path


def require_skill_version(skill: Path, expected: str) -> None:
    source = skill / 'scripts/run_store.py'
    if source.is_symlink() or not source.is_file():
        raise ValueError('missing regular run_store.py for RTC_VERSION')
    try:
        tree = ast.parse(source.read_text(encoding='utf-8'))
    except (OSError, SyntaxError, UnicodeError) as exc:
        raise ValueError('cannot read RTC_VERSION from run_store.py') from exc
    versions = [node.value.value for node in tree.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'RTC_VERSION'
                and isinstance(node.value, ast.Constant)]
    if versions != [expected]:
        raise ValueError(f'expected one RTC_VERSION = {expected!r} in run_store.py, found {versions!r}')

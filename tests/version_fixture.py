"""Assign an explicit version to a disposable Skill copy, independent of HEAD."""
import re
from pathlib import Path

from tools.skill_version import require_skill_version


def set_fixture_version(skill: Path, version: str) -> None:
    store = skill / 'scripts/run_store.py'
    text, count = re.subn(r'(?m)^RTC_VERSION[ \t]*=.*$', f'RTC_VERSION = {version!r}',
                          store.read_text(encoding='utf-8'))
    if count != 1:
        raise AssertionError(f'expected one RTC_VERSION declaration, got {count}')
    store.write_text(text, encoding='utf-8')
    require_skill_version(skill, version)

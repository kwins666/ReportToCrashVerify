"""Real-process helpers for the rtc.py CLI contract tests."""

import json
import subprocess
import sys
from pathlib import Path

ENTRY = Path(__file__).resolve().parents[1] / 'skills/report-to-crash-verify/scripts/rtc.py'
SCRIPTS = ENTRY.parent


def invoke(root, *args, stdin=None, script=None, timeout=15, env=None):
    """Run the real entry point (or a test parser script) in ``root``."""
    entry = ENTRY if script is None else Path(script)
    return subprocess.run(
        [sys.executable, str(entry), *args],
        cwd=root,
        input=stdin,
        text=True,
        encoding='utf-8',
        capture_output=True,
        timeout=timeout,
        env=env,
    )


def reply_from(process, code=0):
    assert process.returncode == code, (
        process.returncode, process.stderr, process.stdout)
    reply = json.loads(process.stdout)
    assert isinstance(reply, dict)
    assert set(reply) == {'success', 'run_id', 'data', 'warnings', 'errors'}
    assert reply['success'] is (code == 0)
    return reply


def call(root, *args, stdin=None, code=0, env=None):
    return reply_from(invoke(root, *args, stdin=stdin, env=env), code=code)


def call_script(root, script, *args, stdin=None, code=0, env=None):
    return reply_from(
        invoke(root, *args, stdin=stdin, script=script, env=env), code=code)


def decoded_json_documents(text):
    """Decode every top-level JSON document in ``text`` (for stray output)."""
    decoder = json.JSONDecoder()
    index = 0
    found = []
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index == len(text):
            return found
        value, index = decoder.raw_decode(text, index)
        found.append(value)

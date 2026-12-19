#!/usr/bin/env python3
"""Report-to-Crash-Verify offline CLI: process, JSON and exit-code boundary.

Every invocation writes exactly one JSON object to stdout::

    {"success": bool, "run_id": str | null, "data": ...,
     "warnings": [...], "errors": [{"code": str, "message": str}, ...]}

Exit codes are ``0`` for success, ``1`` for an unexpected internal failure
(``INTERNAL_ERROR``), ``2`` for invalid input/arguments (``BAD_ARGUMENTS``),
``3`` for a state conflict or missing material (``STATE_CONFLICT`` /
``MISSING_MATERIAL``) and ``4`` for an I/O failure (``IO_ERROR``).

Command handlers receive an ``argparse.Namespace`` and return the dictionary
built by :func:`response`.  A handler that knows why it failed raises
:class:`CommandError` with a stable code and a short fixed message; raw
input, report/source text, paths, exception text and usage output are never
echoed.  The argument parser is configured by this module and never writes
text or calls ``sys.exit`` itself.  Task 2 and later tasks attach their
subparsers with ``set_defaults(handler=...)`` in :func:`build_parser`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any, Mapping, Sequence, TextIO

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_INPUT = 2
EXIT_STATE = 3
EXIT_IO = 4

RESPONSE_KEYS = ('success', 'run_id', 'data', 'warnings', 'errors')

#: Stable error code -> process exit code.  Add new codes here in one place.
ERROR_EXIT_CODES = {
    'BAD_ARGUMENTS': EXIT_INPUT,
    'STATE_CONFLICT': EXIT_STATE,
    'MISSING_MATERIAL': EXIT_STATE,
    'IO_ERROR': EXIT_IO,
    'INTERNAL_ERROR': EXIT_INTERNAL,
}

MAX_ERROR_MESSAGE = 200

_CODE_PATTERN = re.compile(r'^[A-Z][A-Z0-9_]*$')

_BAD_ARGUMENTS_MESSAGE = 'invalid command line arguments'
_DUPLICATE_ARGUMENTS_MESSAGE = 'duplicate command line arguments'
_INTERNAL_MESSAGE = 'internal error'
_IO_MESSAGE = 'filesystem operation failed'


def response(data, *, run_id=None, warnings=(), errors=()):
    """Return the single public response envelope (pure helper from the plan)."""
    return dict(success=not errors, run_id=run_id, data=data,
                warnings=list(warnings), errors=list(errors))


def error_item(code: str, message: str) -> dict[str, str]:
    """Build one error item with a stable code and a short, single-line message.

    The message is emitted verbatim, so callers must pass a fixed short
    description and never raw input, file contents, paths or exception text.
    """
    if not isinstance(code, str) or not _CODE_PATTERN.fullmatch(code):
        raise ValueError('error code must be a stable uppercase identifier')
    if (not isinstance(message, str) or not message
            or len(message) > MAX_ERROR_MESSAGE
            or '\n' in message or '\r' in message):
        raise ValueError('error message must be a short single line')
    return {'code': code, 'message': message}


class CommandError(Exception):
    """A predictable handler failure that is safe to expose as JSON.

    ``code`` and ``message`` are emitted verbatim; keep ``message`` short and
    free of any caller-supplied or exception-derived detail.
    """

    def __init__(self, code: str, message: str, *, exit_code: int | None = None):
        self.item = error_item(code, message)
        self.code = self.item['code']
        self.message = self.item['message']
        if exit_code is None:
            exit_code = ERROR_EXIT_CODES.get(code, EXIT_INTERNAL)
        if exit_code not in (EXIT_INTERNAL, EXIT_INPUT, EXIT_STATE, EXIT_IO):
            raise ValueError('unsupported failure exit code')
        self.exit_code = exit_code
        super().__init__(self.code)


class _UsageFailure(Exception):
    """An argument problem.  argparse's own message is deliberately dropped."""

    def __init__(self, message: str = _BAD_ARGUMENTS_MESSAGE):
        self.message = message
        super().__init__(message)


class _BadEnvelope(Exception):
    """A handler returned something other than the response contract."""


class RtcArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that never prints, calls sys.exit, or echoes input."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault('add_help', False)
        kwargs.setdefault('allow_abbrev', False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        # ``message`` can contain raw argv (for example an invalid choice).
        raise _UsageFailure()

    def exit(self, status=0, message=None):
        raise _UsageFailure()

    def print_usage(self, file=None):
        raise _UsageFailure()

    def print_help(self, file=None):
        raise _UsageFailure()


def add_common_arguments(parser: argparse.ArgumentParser, *,
                         defaults: bool = True) -> argparse.ArgumentParser:
    """Add the three public options from the design to ``parser``.

    Task 2 owns their semantics.  The root parser uses the defaults; command
    parsers should pass ``defaults=False`` (``argparse.SUPPRESS``) so an
    option value given before the command is not overwritten by a subparser
    default.
    """
    default = None if defaults else argparse.SUPPRESS
    parser.add_argument('--project', metavar='DIR', default=default)
    parser.add_argument('--output', metavar='DIR', default=default)
    parser.add_argument('--run', metavar='ID', default=default)
    return parser


def build_parser() -> RtcArgumentParser:
    """Return the root parser.  Tasks 2+ attach command parsers here."""
    parser = RtcArgumentParser(
        prog='rtc.py',
        description='Report-to-Crash-Verify offline CLI',
    )
    add_common_arguments(parser)
    commands = parser.add_subparsers(dest='command', metavar='COMMAND')
    commands.required = True
    # Task 2+: commands.add_parser('init') ... .set_defaults(handler=handler)
    return parser


def exit_code_for(reply: Mapping[str, Any]) -> int:
    """Map a response envelope to its process exit code."""
    errors = reply.get('errors') or []
    codes = {
        item.get('code') for item in errors
        if isinstance(item, dict) and isinstance(item.get('code'), str)
    }
    if not codes:
        return EXIT_OK if reply.get('success') is True else EXIT_INTERNAL
    # More than one kind of error: report the most consequential category.
    for exit_code in (EXIT_IO, EXIT_STATE, EXIT_INPUT, EXIT_INTERNAL):
        if any(ERROR_EXIT_CODES.get(code, EXIT_INTERNAL) == exit_code
               for code in codes):
            return exit_code
    return EXIT_INTERNAL


def _is_envelope(value: Any) -> bool:
    """True only for a response with exactly the documented public shape."""
    if not isinstance(value, dict) or set(value) != set(RESPONSE_KEYS):
        return False
    if type(value['success']) is not bool:
        return False
    run_id = value['run_id']
    if run_id is not None and not isinstance(run_id, str):
        return False
    warnings = value['warnings']
    errors = value['errors']
    if not isinstance(warnings, list) or not isinstance(errors, list):
        return False
    for item in errors:
        if not isinstance(item, dict) or set(item) != {'code', 'message'}:
            return False
        code = item['code']
        message = item['message']
        if not isinstance(code, str) or not _CODE_PATTERN.fullmatch(code):
            return False
        if (not isinstance(message, str) or not message
                or len(message) > MAX_ERROR_MESSAGE
                or '\n' in message or '\r' in message):
            return False
    return value['success'] is (not errors)


def _has_duplicate_option(argv: Sequence[str]) -> bool:
    """Reject a repeated option spelling before argparse can overwrite it.

    Options after ``--`` and a lone ``-`` are positional; everything else
    beginning with ``-`` is counted by its option part (``--name=value``).
    Values that themselves start with ``-`` are parsed as options by argparse,
    so they cannot be valid separate values for this CLI.
    """
    seen: set[str] = set()
    for token in argv:
        if token == '--':
            break
        if not token.startswith('-') or token == '-':
            continue
        option = token.split('=', 1)[0]
        if option in seen:
            return True
        seen.add(option)
    return False


def _dispatch(argv: Sequence[str],
              parser: argparse.ArgumentParser | None) -> dict[str, Any]:
    if _has_duplicate_option(argv):
        raise _UsageFailure(_DUPLICATE_ARGUMENTS_MESSAGE)
    active = build_parser() if parser is None else parser
    namespace = active.parse_args(list(argv))
    handler = getattr(namespace, 'handler', None)
    if not callable(handler):
        raise _UsageFailure()
    reply = handler(namespace)
    if not _is_envelope(reply):
        raise _BadEnvelope()
    return reply


def _encode(reply: Mapping[str, Any]) -> str:
    return json.dumps(reply, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':'))


def _write(stream: TextIO, text: str) -> None:
    """Write one UTF-8 JSON line, independent of the stream's text locale."""
    line = text + '\n'
    binary = getattr(stream, 'buffer', None)
    if binary is not None:
        stream.flush()
        binary.write(line.encode('utf-8'))
        binary.flush()
    else:
        stream.write(line)
        stream.flush()


def _failure_reply(code: str, message: str) -> dict[str, Any]:
    return response({}, errors=[error_item(code, message)])


def main(argv: Sequence[str] | None = None, *,
         parser: argparse.ArgumentParser | None = None,
         stdout: TextIO | None = None) -> int:
    """Run one invocation, write exactly one JSON object, return an exit code.

    Expected usage failures, ``CommandError``, ``OSError`` and any unexpected
    exception become safe envelopes; no traceback or raw detail reaches the
    output.  A handler is any callable stored as ``handler`` on the parsed
    namespace and must return a :func:`response` envelope.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        reply = _dispatch(arguments, parser)
        exit_code = exit_code_for(reply)
        if exit_code == EXIT_OK and reply['success'] is not True:
            raise _BadEnvelope()
        text = _encode(reply)
    except _UsageFailure as failure:
        reply = _failure_reply('BAD_ARGUMENTS', failure.message)
        exit_code = EXIT_INPUT
        text = _encode(reply)
    except argparse.ArgumentError:
        reply = _failure_reply('BAD_ARGUMENTS', _BAD_ARGUMENTS_MESSAGE)
        exit_code = EXIT_INPUT
        text = _encode(reply)
    except CommandError as failure:
        reply = response({}, errors=[failure.item])
        exit_code = failure.exit_code
        text = _encode(reply)
    except OSError:
        reply = _failure_reply('IO_ERROR', _IO_MESSAGE)
        exit_code = EXIT_IO
        text = _encode(reply)
    except (Exception, SystemExit):
        reply = _failure_reply('INTERNAL_ERROR', _INTERNAL_MESSAGE)
        exit_code = EXIT_INTERNAL
        text = _encode(reply)

    try:
        _write(sys.stdout if stdout is None else stdout, text)
    except Exception:
        # Nothing useful can be written if the output stream itself failed.
        return EXIT_IO
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())

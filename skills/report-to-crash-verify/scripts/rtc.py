#!/usr/bin/env python3
"""Report-to-Crash-Verify offline CLI: process, JSON and exit-code boundary.

Every invocation writes exactly one JSON object to stdout::

    {"success": bool, "run_id": str | null, "data": ...,
     "warnings": [...], "errors": [{"code": str, "message": str}, ...]}

Exit codes are ``0`` for success, ``1`` for an unexpected internal failure
(``INTERNAL_ERROR``; only a fixed short message is exposed, never exception
detail), ``2`` for invalid input/arguments (``BAD_ARGUMENTS``), ``3`` for a
state conflict or missing material (``STATE_CONFLICT`` /
``MISSING_MATERIAL``) and ``4`` for an I/O failure (``IO_ERROR``).

Text printed by a handler or its libraries while parsing or dispatching is
sent to stderr, so stdout contains exactly the public JSON object.  Data that
contains a lone surrogate falls back to ASCII-escaped JSON instead of failing
to encode.

Command handlers receive an ``argparse.Namespace`` and return the dictionary
built by :func:`response`.  A handler that knows why it failed raises
:class:`CommandError` with a stable code and a short fixed message; raw
input, report/source text, paths, exception text and usage output are never
echoed.  The argument parser is configured by this module and never writes
text or calls ``sys.exit`` itself.  Task 2 and later tasks attach their
subparsers with ``set_defaults(handler=...)`` in :func:`build_parser`.

Task 2 registers ``init`` (create a project-scoped run and advance its latest
pointer) and ``status`` (read-only run information/progress).  Their storage,
configuration and path rules live in ``run_store``; later tasks add their own
subparsers and handlers in the same place.

Task 3 registers ``import``, ``list`` and ``show``.  Import normalization,
immutable input/diagnostic/finding artifacts, exact mapping validation and
read-only queries live in ``cli_intake``.  Mapping formats (flat/nested JSON
pointer requests and decoded Unicode ``[start,end)`` text ranges), size
limits, artifact references and the full public API are documented in that
module's docstring.

Task 4 registers ``evidence`` and ``verdict``.  Evidence validation, the
JSON record contract, canonical content-addressed archive layout and
final-decision routing live in ``cli_review``; its module docstring is the
reference for Tasks 5 and 7.  A pending review or missing branch is a
successful (exit 0) business result and never writes a final verdict.

Task 5 registers ``resume``, ``validate`` and ``report``.  CLI readiness for
deliberately unbound runs, read-only integrity validation, journaled import
recovery, orphan evidence/verdict adoption and the allowlisted public report
projection live in ``cli_reports``.  ``validate`` maps an integrity failure to
``success: false`` with exit 3 while keeping the structured checks/errors in
``data``.  Optional real-baseline collection/binding lives in
``cli_fingerprints``; the CLI never fabricates a source/build fingerprint.

v0.3 Task 1 registers ``plan``.  ``execution_plan`` validates the closed,
data-only plan contract against a trusted versioned execution config and test
catalog in the run workspace, derives a canonical content ID and atomically
persists ``<run>/execution/plans/<id>.json``.  It records a proposal only:
no process/Docker execution, approval or dynamic evidence is produced.  A
missing config/catalog is a failed envelope with ``MISSING_MATERIAL`` (exit
3) and structured ``data.gaps``; nothing is written in that case.

Attribution Task 4 registers ``attribution`` with ``record``, ``compare``,
``adjudicate`` and ``status``.  ``cli_attribution`` is the process boundary
for the immutable records and read-only derived summary in
``attribution_store``.  ``record``/``compare`` append frozen opinions or a
comparison, ``adjudicate`` appends only an explicit human draft and
``status`` acquires no lock and never writes.  Conflicts, pending reviews and
undetermined opinions are successful business states (exit 0); corrupt
finding records are isolated into structured errors while valid findings are
still returned.  No command prompts or auto-adjudicates.
"""

from __future__ import annotations

import sys

if __name__ == '__main__':
    # Extension modules import ``CommandError`` from ``rtc``.  Running this
    # file as a script makes it ``__main__``, so alias the name before any
    # other import; otherwise those modules load a second copy of rtc.py and
    # raise a distinct exception class that main() cannot catch.
    sys.modules.setdefault('rtc', sys.modules[__name__])

import argparse
import contextlib
import json
import re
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
    'CONTROLLER_UNAVAILABLE': EXIT_STATE,
    'CONTROLLER_PROTOCOL_ERROR': EXIT_STATE,
    'EXECUTION_BLOCKED': EXIT_STATE,
    'EXECUTION_STATUS_UNKNOWN': EXIT_STATE,
}

MAX_ERROR_MESSAGE = 200

_CODE_PATTERN = re.compile(r'^[A-Z][A-Z0-9_]+$')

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

    ``code`` must be registered in :data:`ERROR_EXIT_CODES`; unknown or
    malformed codes raise ``ValueError`` rather than guessing an exit code.
    The message is emitted verbatim, so callers must pass a fixed short
    description and never raw input, file contents, paths or exception text.
    """
    if (not isinstance(code, str) or not _CODE_PATTERN.fullmatch(code)
            or code not in ERROR_EXIT_CODES):
        raise ValueError('error code must be a registered uppercase identifier')
    if (not isinstance(message, str) or not message
            or len(message) > MAX_ERROR_MESSAGE
            or '\n' in message or '\r' in message):
        raise ValueError('error message must be a short single line')
    return {'code': code, 'message': message}


class CommandError(Exception):
    """A predictable handler failure that is safe to expose as JSON.

    ``code`` and ``message`` are emitted verbatim; keep ``message`` short and
    free of any caller-supplied or exception-derived detail.  ``code`` must be
    registered in :data:`ERROR_EXIT_CODES` and therefore fixes the exit code;
    an explicit ``exit_code`` is accepted only when it equals that mapping.
    """

    def __init__(self, code: str, message: str, *, exit_code: int | None = None):
        self.item = error_item(code, message)
        self.code = self.item['code']
        self.message = self.item['message']
        expected = ERROR_EXIT_CODES[code]
        if exit_code is not None and (
                type(exit_code) is not int or exit_code != expected):
            raise ValueError('exit code must match the registered error code')
        self.exit_code = expected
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
                         defaults: bool = False) -> argparse.ArgumentParser:
    """Add the three public options from the design to ``parser``.

    Task 2 owns their semantics.  The default ``defaults=False`` uses
    ``argparse.SUPPRESS`` so an option value given before a subcommand is not
    overwritten by the subparser's defaults.  The root parser passes
    ``defaults=True`` to install the public ``None`` defaults.
    """
    default = None if defaults else argparse.SUPPRESS
    parser.add_argument('--project', metavar='DIR', default=default)
    parser.add_argument('--output', metavar='DIR', default=default)
    parser.add_argument('--run', metavar='ID', default=default)
    return parser


def _init_handler(args):
    # Imported lazily: run_store imports CommandError from this module.
    from run_store import initialize_run

    if args.run is not None:
        raise CommandError('BAD_ARGUMENTS', 'init does not accept --run')
    data = initialize_run(
        project=args.project, output=args.output, mode=args.mode,
        quality_policy=args.quality_policy)
    return response(data, run_id=data['run_id'])


def _status_handler(args):
    from run_store import status_run

    data = status_run(
        project=args.project, output=args.output, run_id=args.run)
    return response(data, run_id=data['run_id'])


def _import_handler(args):
    from cli_intake import import_report

    data = import_report(
        project=args.project, output=args.output, run_id=args.run,
        report_format=args.format_name, file_path=args.file_path,
        use_stdin=args.use_stdin, mapping=args.mapping)
    return response(data, run_id=data['run_id'])


def _list_handler(args):
    from cli_intake import list_findings

    data = list_findings(
        project=args.project, output=args.output, run_id=args.run,
        limit=args.limit, offset=args.offset)
    return response(data, run_id=data['run_id'])


def _show_handler(args):
    from cli_intake import show_finding

    data = show_finding(
        args.finding_id, project=args.project, output=args.output,
        run_id=args.run)
    return response(data, run_id=data['run_id'])


def _evidence_handler(args):
    from cli_review import archive_evidence

    data = archive_evidence(
        args.finding_id, file_path=args.file_path,
        base_dir=args.base_dir, project=args.project, output=args.output,
        run_id=args.run)
    return response(data, run_id=data['run_id'])


def _verdict_handler(args):
    from cli_review import resolve_verdict

    data = resolve_verdict(
        args.finding_id, project=args.project, output=args.output,
        run_id=args.run)
    return response(data, run_id=data['run_id'])


def _resume_handler(args):
    from cli_reports import resume_run

    data = resume_run(
        project=args.project, output=args.output, run_id=args.run)
    errors = []
    if not data.get('valid', False):
        errors = [error_item(
            'STATE_CONFLICT', 'run recovery left unresolved integrity errors')]
    return response(data, run_id=data.get('run_id'), errors=errors)


def _validate_handler(args):
    from cli_reports import validate_run

    data = validate_run(
        project=args.project, output=args.output, run_id=args.run)
    errors = []
    if not data.get('valid', False):
        errors = [error_item('STATE_CONFLICT', 'run validation failed')]
    return response(data, run_id=data.get('run_id'), errors=errors)


def _report_handler(args):
    from cli_reports import report_run

    data = report_run(
        project=args.project, output=args.output, run_id=args.run,
        include_description=args.include_description,
        locale=getattr(args, 'locale', 'en'))
    return response(data, run_id=data.get('run_id'))


def _fingerprint_handler(args):
    from cli_fingerprints import bind, refresh, show

    options = dict(project=args.project, output=args.output,
                   run_id=args.run)
    if args.action == 'bind':
        data = bind(**options)
    elif args.action == 'refresh':
        data = refresh(**options)
    else:
        data = show(**options)
    return response(data, run_id=data.get('run_id'))


def _history_handler(args):
    from cli_history import bind_history, import_history, list_history
    if args.action == 'import':
        if not args.file:
            raise CommandError('BAD_ARGUMENTS', 'history import requires --file')
        data = import_history(file_path=args.file, project=args.project,
                              output=args.output, run_id=args.run)
    elif args.action == 'bind':
        if not args.record_id or not args.finding_id or not args.basis:
            raise CommandError(
                'BAD_ARGUMENTS',
                'history bind requires --record-id, --finding-id and --basis')
        data = bind_history(
            record_id=args.record_id, finding_id=args.finding_id,
            basis=list(args.basis), project=args.project,
            output=args.output, run_id=args.run)
    else:
        from run_store import locate_run
        context = locate_run(project=args.project, output=args.output, run_id=args.run)
        data = {'run_id': context['run_id'], 'records': list_history(context['run_dir'])}
    return response(data, run_id=data.get('run_id'))


def _plan_handler(args):
    from execution_plan import plan_run

    data = plan_run(
        project=args.project, output=args.output, run_id=args.run,
        profile=args.profile)
    if data.get('status') != 'PLANNED':
        # Missing trusted execution inputs are a structured gap, not a plan.
        # Return a failed envelope with the same stable exit code as other
        # missing material while keeping the gap details in ``data``.
        errors = [error_item(
            'MISSING_MATERIAL',
            'engineering test plan is blocked by missing inputs')]
        return response(data, run_id=data.get('run_id'), errors=errors)
    return response(data, run_id=data.get('run_id'))


def _controller_operation(args, operation):
    """Submit one closed execute/cancel request to the trusted controller.

    The CLI never executes a recipe, starts Docker or fabricates an approval.
    It forwards only validated plan/finding/run identifiers over the local
    controller endpoint through ControllerClient.  Without a configured
    endpoint (or when the controller is absent) the structured UNAVAILABLE
    result is returned with no fallback execution.
    """
    from controller_client import ControllerClient, ControllerClientError

    context = None
    try:
        from run_store import locate_run
        context = locate_run(
            project=args.project, output=args.output, run_id=args.run)
    except CommandError:
        if args.endpoint is not None:
            raise
        # No controller is configured: return the structured unavailable
        # result even when local run resolution is unavailable.
        context = None
    run_id = context.get('run_id') if isinstance(context, Mapping) else args.run
    workspace_root = (context.get('workspace_root')
                      if isinstance(context, Mapping) else None)
    try:
        client_options = {}
        if getattr(args, 'timeout', None) is not None:
            client_options['timeout'] = args.timeout
        client = ControllerClient(args.endpoint, workspace_root=workspace_root,
                                  **client_options)
        if operation == 'execute':
            result = client.execute_job(
                args.plan_id, args.finding_id, run_id=run_id)
        else:
            result = client.cancel_job(args.plan_id, run_id=run_id)
    except ControllerClientError as exc:
        data = {
            'schema_version': 1, 'ok': False, 'status': 'ERROR',
            'code': exc.code, 'available': False, 'executed': False,
            'operation': operation, 'response': None,
        }
        return response(data, run_id=run_id, errors=[error_item(
            'BAD_ARGUMENTS', 'controller request or endpoint is invalid')])
    if result.get('status') == 'UNAVAILABLE':
        return response(result, run_id=run_id, errors=[error_item(
            'CONTROLLER_UNAVAILABLE', 'trusted controller is unavailable')])
    if (result.get('status') == 'UNKNOWN'
            or result.get('reconciliation_required') is True):
        return response(result, run_id=run_id, errors=[error_item(
            'EXECUTION_STATUS_UNKNOWN',
            'controller may have received the request; state is unknown and reconciliation is required')])
    if result.get('status') == 'ERROR':
        return response(result, run_id=run_id, errors=[error_item(
            'CONTROLLER_PROTOCOL_ERROR',
            'controller response was not trustworthy')])
    if result.get('ok') is not True:
        return response(result, run_id=run_id, errors=[error_item(
            'EXECUTION_BLOCKED', 'controller did not complete the execution request')])
    return response(result, run_id=run_id)


def _execute_handler(args):
    return _controller_operation(args, 'execute')


def _cancel_handler(args):
    return _controller_operation(args, 'cancel')


def _attribution_handler(args):
    from cli_attribution import (
        adjudicate,
        attribution_overview,
        compare_opinions,
        help_data,
        record_opinion,
    )

    action = getattr(args, 'attribution_command', None)
    if action is None:
        if getattr(args, 'attribution_help', False):
            return response(help_data())
        raise CommandError('BAD_ARGUMENTS', 'attribution requires a subcommand')
    options = dict(
        project=args.project, output=args.output, run_id=args.run)
    if action == 'record':
        data = record_opinion(
            args.finding_id, file_path=args.file_path, **options)
    elif action == 'compare':
        data = compare_opinions(
            args.finding_id,
            executor_id=args.executor_id,
            blind_id=args.blind_id,
            record_id=args.record_id,
            actor=args.actor,
            created_at=args.created_at,
            public_difference=args.public_difference,
            **options)
    elif action == 'adjudicate':
        data = adjudicate(
            args.finding_id, file_path=args.file_path, **options)
    else:
        data = attribution_overview(
            finding_id=args.finding_id, **options)
        errors = [
            error_item(item['code'], item['message'])
            for item in data.get('errors', [])
        ]
        return response(data, run_id=data.get('run_id'), errors=errors)
    return response(data, run_id=data.get('run_id'))


def build_parser() -> RtcArgumentParser:
    """Return the root parser.  Tasks 2+ attach command parsers here."""
    parser = RtcArgumentParser(
        prog='rtc.py',
        description='Report-to-Crash-Verify offline CLI',
    )
    add_common_arguments(parser, defaults=True)
    commands = parser.add_subparsers(dest='command', metavar='COMMAND')
    commands.required = True

    init_parser = commands.add_parser(
        'init', help='initialize a new run for the project')
    add_common_arguments(init_parser)
    init_parser.add_argument(
        '--mode', metavar='MODE', type=str.upper,
        choices=('AUTO', 'INTERACTIVE'), default=None,
        help='explicit review mode preference')
    init_parser.add_argument(
        '--quality-policy', choices=('dqm-v1',), default=None,
        help='pin an evidence-quality policy for this new run')
    init_parser.set_defaults(handler=_init_handler)

    status_parser = commands.add_parser(
        'status', help='show run information and progress without changing state')
    add_common_arguments(status_parser)
    status_parser.set_defaults(handler=_status_handler)

    import_parser = commands.add_parser(
        'import',
        help='import a report and persist normalized findings',
        description=(
            'Import one report from --file or --stdin. Formats: sarif, json, '
            'markdown, text (natural is an alias for text). SARIF is parsed '
            'directly. JSON needs --mapping with pointer requests; markdown '
            'and text need --mapping with decoded Unicode character ranges '
            '[start,end). --mapping accepts inline JSON, @FILE or a plain '
            'file path. See cli_intake.py for the exact mapping fields, '
            '1 MiB limits and artifact layout.'))
    add_common_arguments(import_parser)
    import_parser.add_argument(
        '--format', dest='format_name', metavar='FORMAT', required=True,
        choices=('sarif', 'json', 'markdown', 'text', 'natural'),
        help='report format; natural is an alias of text')
    source = import_parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        '--file', dest='file_path', metavar='PATH',
        help='read the report from one existing file')
    source.add_argument(
        '--stdin', dest='use_stdin', action='store_true',
        help='read bounded strict UTF-8 report bytes from standard input')
    import_parser.add_argument(
        '--mapping', metavar='JSON_OR_@FILE', default=None,
        help=(
            'mapping JSON array (inline or @FILE/plain path): JSON pointer '
            'requests for json, exact character ranges for markdown/text; '
            'not allowed for sarif'))
    import_parser.set_defaults(handler=_import_handler)

    list_parser = commands.add_parser(
        'list',
        help='list finding summaries without changing the run',
        description=(
            'Return finding summaries ordered by numeric finding id. '
            'Duplicates are included with duplicate_of. Pagination returns '
            'total, limit and offset; the default limit is 100.'))
    add_common_arguments(list_parser)
    list_parser.add_argument(
        '--limit', metavar='N', type=int, default=100,
        help='maximum number of items to return (default 100)')
    list_parser.add_argument(
        '--offset', metavar='N', type=int, default=0,
        help='number of ordered items to skip (default 0)')
    list_parser.set_defaults(handler=_list_handler)

    show_parser = commands.add_parser(
        'show',
        help='show one full normalized finding without changing the run',
        description=(
            'Return the full normalized finding, its aggregate/stage status '
            'and run-relative artifact paths. FINDING_ID has the form '
            'FIND-001.'))
    add_common_arguments(show_parser)
    show_parser.add_argument(
        'finding_id', metavar='FINDING_ID',
        help='numeric finding identifier such as FIND-001')
    show_parser.set_defaults(handler=_show_handler)

    evidence_parser = commands.add_parser(
        'evidence',
        help='validate and archive one reviewed evidence or review record',
        description=(
            'Archive one schema-valid static, dynamic, independent_review or '
            'limitation JSON record for FINDING_ID. Refs are existing '
            'regular files resolved below the record directory or --base-dir. '
            'Identical resubmission is a no-op; changed content is a state '
            'conflict. The cli_review module documents the exact record and '
            'manifest contracts, limits and digest fields.'))
    add_common_arguments(evidence_parser)
    evidence_parser.add_argument(
        'finding_id', metavar='FINDING_ID',
        help='numeric finding identifier such as FIND-001')
    evidence_parser.add_argument(
        '--file', dest='file_path', metavar='PATH', required=True,
        help='path to one bounded UTF-8 JSON evidence/review record')
    evidence_parser.add_argument(
        '--base-dir', dest='base_dir', metavar='DIR', default=None,
        help=(
            'directory used to resolve record artifact refs; default is the '
            'directory containing --file'))
    evidence_parser.set_defaults(handler=_evidence_handler)

    verdict_parser = commands.add_parser(
        'verdict',
        help='resolve one final verdict from archived evidence when allowed',
        description=(
            'Read archived static/dynamic evidence and the one persisted '
            'independent review, then call scheduler.final_decision. A '
            'PENDING or REVIEW_REQUIRED business result is success (exit 0) '
            'and does not write verdict.json; a final result is validated '
            'against verdict.schema.json before the judge stage is saved.'))
    add_common_arguments(verdict_parser)
    verdict_parser.add_argument(
        'finding_id', metavar='FINDING_ID',
        help='numeric finding identifier such as FIND-001')
    verdict_parser.set_defaults(handler=_verdict_handler)

    resume_parser = commands.add_parser(
        'resume',
        help='explicitly recover an interrupted run and report pending work',
        description=(
            'Check version/artifact integrity, convert RUNNING stages to '
            'INTERRUPTED, repair journaled interrupted imports, adopt '
            'validated orphan evidence/verdict/report artifacts and sweep '
            'only safe owned staging directories. It never starts an '
            'external command and never fabricates a source/build baseline.'))
    add_common_arguments(resume_parser)
    resume_parser.set_defaults(handler=_resume_handler)

    validate_parser = commands.add_parser(
        'validate',
        help='validate run structure, artifacts, hashes, bindings and reports',
        description=(
            'Strictly read-only integrity validation of state, metadata, '
            'manifest, config, environment, import snapshots, findings, '
            'archives, verdict bindings, references and report freshness. '
            'Returns structured checks/errors with stable codes and IDs; '
            'integrity failures exit 3.'))
    add_common_arguments(validate_parser)
    validate_parser.set_defaults(handler=_validate_handler)

    report_parser = commands.add_parser(
        'report',
        help='regenerate the offline JSON, Markdown and HTML report views',
        description=(
            'Project validated state into allowlisted public rows and write '
            'reports/summary.{json,md,html} plus reports/manifest.json. '
            'Findings without a trusted final verdict are truthful incomplete '
            'rows. Evidence is referenced, not embedded. Titles/paths remain '
            'the caller redaction responsibility; --include-description '
            'opts a caller-vetted safe finding description into rows.'))
    add_common_arguments(report_parser)
    report_parser.add_argument(
        '--include-description', dest='include_description',
        action='store_true',
        help='include the finding description (caller attests it is safe)')
    report_parser.add_argument(
        '--locale', choices=('en', 'zh-CN'), default='en',
        help='report language; zh-CN adds localized pages and dimensions')
    report_parser.set_defaults(handler=_report_handler)

    fingerprint_parser = commands.add_parser(
        'fingerprint',
        help='show, bind or refresh an optional real source baseline',
        description=(
            'show is read-only and reports the stored baseline, the freshly '
            'collected current one and whether they match. bind writes a '
            'collected baseline into a pristine unbound git-checkout run; '
            'refresh re-collects and, when the baseline is known to differ, '
            'invalidates stale stages and retracts a stale verdict. Unknown '
            'current inputs never invalidate or bind. Only local git '
            'metadata/diff content is inspected; no target is executed.'))
    add_common_arguments(fingerprint_parser)
    fingerprint_parser.add_argument(
        'action', metavar='ACTION', nargs='?', default='show',
        choices=('show', 'bind', 'refresh'),
        help='show (default), bind or refresh the run baseline')
    fingerprint_parser.set_defaults(handler=_fingerprint_handler)

    history_parser = commands.add_parser(
        'history',
        help='inspect, import or explicitly bind isolated historical evidence')
    add_common_arguments(history_parser)
    history_parser.add_argument('action', choices=('import', 'list', 'bind'))
    history_parser.add_argument('--file', metavar='PATH', default=None)
    history_parser.add_argument('--record-id', metavar='ID', default=None)
    history_parser.add_argument('--finding-id', metavar='ID', default=None)
    history_parser.add_argument('--basis', metavar='EVIDENCE_ID',
                                action='append', default=None)
    history_parser.set_defaults(handler=_history_handler)

    plan_parser = commands.add_parser(
        'plan',
        help='validate and persist an immutable data-only engineering test plan',
        description=(
            'Build a closed, versioned plan from the trusted test catalog and '
            'execution configuration in the run workspace, then atomically '
            'persist it below <run>/execution/plans/<plan-id>.json. Requires '
            'an explicit existing --run and matching --project (or cwd) '
            'identity. This command only records a proposal: it starts no '
            'program or container and grants no approval. Missing config or '
            'catalog returns structured gaps without writing a plan.'))
    add_common_arguments(plan_parser)
    plan_parser.add_argument(
        '--profile', metavar='PROFILE', required=True,
        choices=('quick', 'standard', 'deep'),
        help='approved resource/test tier: quick, standard or deep')
    plan_parser.set_defaults(handler=_plan_handler)

    execute_parser = commands.add_parser(
        'execute',
        help='submit one approved plan/finding to the trusted controller',
        description=(
            'Forward only the validated plan ID, existing finding ID and run '
            'identity to the configured local controller endpoint through '
            'ControllerClient. This command never runs Docker or a recipe '
            'locally, never approves itself, and returns a structured '
            'UNAVAILABLE result with no fallback execution when no controller '
            'is reachable. Trusted recipe commands are fixed by the '
            'controller.'))
    add_common_arguments(execute_parser)
    execute_parser.add_argument(
        '--plan-id', dest='plan_id', metavar='ID', required=True,
        help='immutable engineering test plan content ID')
    execute_parser.add_argument(
        '--finding-id', dest='finding_id', metavar='ID', required=True,
        help='existing finding identifier such as FIND-001')
    execute_parser.add_argument(
        '--endpoint', metavar='PATH', default=None,
        help='trusted controller local Unix-domain socket outside the workspace')
    execute_parser.add_argument(
        '--timeout', metavar='SECONDS', type=float, default=None,
        help='optional controller response timeout from 0 to 300 seconds')
    execute_parser.set_defaults(handler=_execute_handler)

    cancel_parser = commands.add_parser(
        'cancel',
        help='request cancellation of one plan job from the trusted controller',
        description=(
            'Forward only the validated plan ID and run identity to the '
            'configured local controller endpoint through ControllerClient. '
            'Unknown plans or an absent controller return structured results; '
            'no local process or fallback execution is started.'))
    add_common_arguments(cancel_parser)
    cancel_parser.add_argument(
        '--plan-id', dest='plan_id', metavar='ID', required=True,
        help='immutable engineering test plan content ID')
    cancel_parser.add_argument(
        '--endpoint', metavar='PATH', default=None,
        help='trusted controller local Unix-domain socket outside the workspace')
    cancel_parser.add_argument(
        '--timeout', metavar='SECONDS', type=float, default=None,
        help='optional controller response timeout from 0 to 300 seconds')
    cancel_parser.set_defaults(handler=_cancel_handler)

    attribution_parser = commands.add_parser(
        'attribution',
        help='record, compare, adjudicate or summarize crash attribution reviews',
        description=(
            'Record one bounded frozen EXECUTOR/BLIND opinion, append a '
            'COMPARISON of two frozen opinions, append an explicit human '
            'ADJUDICATION draft, or read the derived status summary. The '
            'host derives material dependencies and never prompts or '
            'auto-adjudicates. Conflicts, PENDING and UNDETERMINED are '
            'successful business states; corrupt finding records fail while '
            'valid findings are preserved. Use "attribution --help" for '
            'the four subcommands.'))
    add_common_arguments(attribution_parser)
    attribution_parser.add_argument(
        '--help', dest='attribution_help', action='store_true',
        help='list the attribution subcommands and their usage')
    attribution_parser.set_defaults(handler=_attribution_handler)
    attribution_commands = attribution_parser.add_subparsers(
        dest='attribution_command', metavar='ACTION')

    attribution_record = attribution_commands.add_parser(
        'record',
        help='record one frozen EXECUTOR or BLIND opinion')
    add_common_arguments(attribution_record)
    attribution_record.add_argument(
        '--finding', dest='finding_id', metavar='FINDING_ID', required=True,
        help='numeric finding identifier such as FIND-001')
    attribution_record.add_argument(
        '--file', dest='file_path', metavar='PATH', required=True,
        help=(
            'bounded strict UTF-8 JSON EXECUTOR/BLIND opinion; the host '
            'derives dependencies'))
    attribution_record.set_defaults(handler=_attribution_handler)

    attribution_compare = attribution_commands.add_parser(
        'compare',
        help='append a COMPARISON of two frozen attribution opinions')
    add_common_arguments(attribution_compare)
    attribution_compare.add_argument(
        '--finding', dest='finding_id', metavar='FINDING_ID', required=True,
        help='numeric finding identifier such as FIND-001')
    attribution_compare.add_argument(
        '--executor', dest='executor_id', metavar='RECORD_ID', required=True,
        help='existing frozen EXECUTOR opinion record id')
    attribution_compare.add_argument(
        '--blind', dest='blind_id', metavar='RECORD_ID', required=True,
        help='existing frozen BLIND opinion record id')
    attribution_compare.add_argument(
        '--id', dest='record_id', metavar='RECORD_ID', required=True,
        help='new comparison record id')
    attribution_compare.add_argument(
        '--actor', metavar='NAME', required=True,
        help='identifier of the host actor appending the comparison')
    attribution_compare.add_argument(
        '--created-at', dest='created_at', metavar='ISO', default=None,
        help='UTC ISO timestamp; defaults to the current UTC time')
    attribution_compare.add_argument(
        '--public-difference', dest='public_difference', metavar='TEXT',
        default=None,
        help='optional public explanation of the difference')
    attribution_compare.set_defaults(handler=_attribution_handler)

    attribution_adjudicate = attribution_commands.add_parser(
        'adjudicate',
        help='append only an explicit human ADJUDICATION draft')
    add_common_arguments(attribution_adjudicate)
    attribution_adjudicate.add_argument(
        '--finding', dest='finding_id', metavar='FINDING_ID', required=True,
        help='numeric finding identifier such as FIND-001')
    attribution_adjudicate.add_argument(
        '--file', dest='file_path', metavar='PATH', required=True,
        help=(
            'bounded strict UTF-8 JSON ADJUDICATION draft; the host '
            'derives dependencies'))
    attribution_adjudicate.set_defaults(handler=_attribution_handler)

    attribution_status = attribution_commands.add_parser(
        'status',
        help='read attribution status and aggregate pending counts')
    add_common_arguments(attribution_status)
    attribution_status.add_argument(
        '--finding', dest='finding_id', metavar='FINDING_ID', default=None,
        help='limit the read-only summary to one finding')
    attribution_status.set_defaults(handler=_attribution_handler)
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
        try:
            error_item(item['code'], item['message'])
        except ValueError:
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


def _encode(reply: Mapping[str, Any], *, ensure_ascii: bool = False) -> str:
    return json.dumps(reply, ensure_ascii=ensure_ascii, allow_nan=False,
                      separators=(',', ':'))


def _encode_payloads(reply: Mapping[str, Any]) -> tuple[bytes, bytes]:
    """Return the UTF-8 line and an ASCII-escaped fallback for that line.

    ``json.dumps`` emits a lone surrogate as a raw code point when
    ``ensure_ascii=False``; encoding that text as UTF-8 raises
    ``UnicodeEncodeError``.  In that case use the ASCII-escaped form, which is
    valid JSON with the same decoded value.
    """
    fallback = (_encode(reply, ensure_ascii=True) + '\n').encode('ascii')
    try:
        payload = (_encode(reply) + '\n').encode('utf-8')
    except UnicodeEncodeError:
        payload = fallback
    return payload, fallback


def _write(stream: TextIO, payload: bytes, fallback: bytes) -> None:
    """Write a prepared one-line JSON payload, independent of text locale."""
    binary = getattr(stream, 'buffer', None)
    if binary is not None:
        stream.flush()
        binary.write(payload)
        binary.flush()
        return
    try:
        stream.write(payload.decode('utf-8'))
    except UnicodeEncodeError:
        stream.write(fallback.decode('ascii'))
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
    namespace and must return a :func:`response` envelope.  Text printed while
    parsing or dispatching is redirected to stderr, keeping stdout to the one
    JSON object.  Successful replies containing lone surrogates are written as
    ASCII-escaped JSON; an actual output stream failure returns ``EXIT_IO``.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            reply = _dispatch(arguments, parser)
        exit_code = exit_code_for(reply)
        if exit_code == EXIT_OK and reply['success'] is not True:
            raise _BadEnvelope()
    except _UsageFailure as failure:
        reply = _failure_reply('BAD_ARGUMENTS', failure.message)
        exit_code = EXIT_INPUT
    except argparse.ArgumentError:
        reply = _failure_reply('BAD_ARGUMENTS', _BAD_ARGUMENTS_MESSAGE)
        exit_code = EXIT_INPUT
    except CommandError as failure:
        reply = response({}, errors=[failure.item])
        exit_code = failure.exit_code
    except OSError:
        reply = _failure_reply('IO_ERROR', _IO_MESSAGE)
        exit_code = EXIT_IO
    except (Exception, SystemExit):
        reply = _failure_reply('INTERNAL_ERROR', _INTERNAL_MESSAGE)
        exit_code = EXIT_INTERNAL

    try:
        payload, fallback = _encode_payloads(reply)
    except Exception:
        reply = _failure_reply('INTERNAL_ERROR', _INTERNAL_MESSAGE)
        exit_code = EXIT_INTERNAL
        payload, fallback = _encode_payloads(reply)

    try:
        _write(sys.stdout if stdout is None else stdout, payload, fallback)
    except Exception:
        # Nothing useful can be written if the output stream itself failed.
        return EXIT_IO
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())

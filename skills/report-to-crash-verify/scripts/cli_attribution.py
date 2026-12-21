"""Unattended attribution review CLI commands (Task 4).

This module is the process-level boundary for the immutable attribution
records owned by :mod:`attribution_store`.  It adds no review policy of its
own: the store derives material dependencies, rejects stale or forged
references and computes every status.  In particular:

* ``record_opinion`` accepts one bounded, strict-UTF-8 JSON EXECUTOR or BLIND
  opinion.  A submitter-supplied ``dependencies`` list is ignored and
  replaced by the current material snapshot.  COMPARISON and ADJUDICATION
  documents are never accepted on this path.
* ``compare_opinions`` appends a COMPARISON of two frozen opinion records.
  The host validates both records, their role kinds and their current
  dependency snapshot.
* ``adjudicate`` accepts only an explicit human ADJUDICATION draft.  It
  never consults stdin and never chooses a decision or fills a rationale;
  the store still derives the complete dependency list and verifies the
  structural ``supersedes`` head.
* ``attribution_overview`` is strictly read-only and acquires no lock.  It
  enumerates state findings in numeric order and returns each derived
  status plus the aggregate ``human_pending``, ``needs_review`` and
  ``unresolved`` finding IDs and counts.  A corrupt or unreadable finding is
  reported in ``data.errors`` and the top-level envelope while valid findings
  remain in the result.

Business states such as ATTRIBUTION_CONFLICT, PENDING and UNDETERMINED are
successful results (exit 0).  Only real command/validation/I-O failures make
the response fail.  The command handlers in :mod:`rtc` turn isolated status
errors into the public envelope; nothing here writes during a status read or
report render.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import attribution_store
import run_store
import state
from rtc import CommandError


MAX_ATTRIBUTION_INPUT_BYTES = 1024 * 1024

_FINDING_ID_RE = re.compile(r'FIND-[0-9]{3,}\Z')

_REVIEW_STATE_ORDER = (
    'PENDING',
    'AGREED',
    'UNDETERMINED',
    'ATTRIBUTION_CONFLICT',
    'ADJUDICATED',
    'STALE',
)

_ADJUDICATION_DRAFT_FIELDS = frozenset({
    'version',
    'id',
    'run_id',
    'finding_id',
    'kind',
    'created_at',
    'actor',
    'dependencies',
    'decision',
    'rationale',
    'evidence_refs',
    'review_refs',
    'comparison',
    'supersedes',
})

_HELP_DESCRIPTIONS = {
    'record': (
        'record --finding FINDING_ID --file PATH: append one frozen EXECUTOR '
        'or BLIND opinion; the host derives its dependencies'),
    'compare': (
        'compare --finding FINDING_ID --executor RECORD_ID --blind RECORD_ID '
        '--id RECORD_ID --actor NAME [--created-at ISO] '
        '[--public-difference TXT]: append a COMPARISON of two frozen '
        'opinions'),
    'adjudicate': (
        'adjudicate --finding FINDING_ID --file PATH: append only an '
        'explicit human ADJUDICATION draft; the host derives dependencies'),
    'status': (
        'status [--finding FINDING_ID]: read-only derived status and '
        'aggregate review counts without a lock'),
}


def _bad(message):
    raise CommandError('BAD_ARGUMENTS', message)


def _missing(message):
    raise CommandError('MISSING_MATERIAL', message)


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate JSON object key')
        value[key] = item
    return value


def _parse_json(raw):
    """Parse strict UTF-8 JSON, rejecting duplicate keys and NaN/Infinity."""
    try:
        return json.loads(
            raw.decode('utf-8'),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        _bad('attribution input is not valid strict UTF-8 JSON')


def _read_bounded_input(path, cwd):
    """Read one bounded regular file without following a final symlink."""
    if not isinstance(path, (str, os.PathLike)):
        _bad('attribution input path is invalid')
    try:
        input_path = Path(path)
    except (TypeError, ValueError):
        _bad('attribution input path is invalid')
    if not str(input_path):
        _bad('attribution input path is invalid')
    if not input_path.is_absolute():
        input_path = Path(cwd) / input_path
    try:
        info = os.lstat(input_path)
    except (FileNotFoundError, NotADirectoryError):
        _missing('attribution input file was not found')
    except ValueError:
        _bad('attribution input path is invalid')
    except OSError:
        raise
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _bad('attribution input must be a regular file')
    if info.st_size > MAX_ATTRIBUTION_INPUT_BYTES:
        _bad('attribution input exceeds the size limit')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        descriptor = os.open(input_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            _bad('attribution input must be a regular file')
        if isinstance(exc, FileNotFoundError):
            _missing('attribution input file was not found')
        raise
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            _bad('attribution input must be a regular file')
        if opened.st_size > MAX_ATTRIBUTION_INPUT_BYTES:
            _bad('attribution input exceeds the size limit')
        with os.fdopen(descriptor, 'rb') as handle:
            descriptor = None
            raw = handle.read(MAX_ATTRIBUTION_INPUT_BYTES + 1)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if len(raw) > MAX_ATTRIBUTION_INPUT_BYTES:
        _bad('attribution input exceeds the size limit')
    return _parse_json(raw)


def _check_finding_id(finding_id):
    if (not isinstance(finding_id, str)
            or _FINDING_ID_RE.fullmatch(finding_id) is None):
        _bad('finding id is invalid')


def _require_finding(context, finding_id):
    if finding_id not in context['state'].get('findings', {}):
        _missing('the requested finding was not found')


def _finding_sort_key(finding_id):
    match = re.fullmatch(r'FIND-([0-9]+)', finding_id)
    if match is not None:
        return (0, int(match.group(1)), finding_id)
    return (1, 0, finding_id)


def _record_result(record):
    raw = state._serialize(record)
    return {
        'run_id': record['run_id'],
        'finding_id': record['finding_id'],
        'id': record['id'],
        'kind': record['kind'],
        'version': record['version'],
        'record_ref': 'attribution/{}/{}.json'.format(
            record['finding_id'], record['id']),
        'record_sha256': hashlib.sha256(raw).hexdigest(),
        'record': copy.deepcopy(record),
    }


def _utc_now():
    return datetime.now(timezone.utc).replace(
        microsecond=0).isoformat().replace('+00:00', 'Z')


def record_opinion(finding_id, *, file_path, project=None, output=None,
                   run_id=None, cwd=None, environ=None):
    """Record one bounded EXECUTOR/BLIND opinion with host dependencies."""
    _check_finding_id(finding_id)
    work_cwd = Path.cwd() if cwd is None else Path(cwd)
    payload = _read_bounded_input(file_path, work_cwd)
    if not isinstance(payload, Mapping):
        _bad('attribution opinion must be a JSON object')
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    _require_finding(context, finding_id)
    if payload.get('finding_id') != finding_id:
        _bad('attribution opinion names another finding')
    record = attribution_store.record_opinion(
        Path(context['run_dir']), payload)
    return _record_result(record)


def compare_opinions(finding_id, *, executor_id, blind_id, record_id, actor,
                     created_at=None, public_difference=None, project=None,
                     output=None, run_id=None, cwd=None, environ=None):
    """Append a COMPARISON of two frozen EXECUTOR/BLIND opinion records."""
    _check_finding_id(finding_id)
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    _require_finding(context, finding_id)
    if created_at is None:
        created_at = _utc_now()
    record = attribution_store.create_comparison(
        Path(context['run_dir']), finding_id, executor_id, blind_id,
        record_id=record_id, actor=actor, created_at=created_at,
        public_difference=public_difference)
    return _record_result(record)


def adjudicate(finding_id, *, file_path, project=None, output=None,
               run_id=None, cwd=None, environ=None):
    """Append one explicit human ADJUDICATION supplied as a bounded draft."""
    _check_finding_id(finding_id)
    work_cwd = Path.cwd() if cwd is None else Path(cwd)
    draft = _read_bounded_input(file_path, work_cwd)
    if not isinstance(draft, Mapping):
        _bad('adjudication draft must be a JSON object')
    if set(draft) - _ADJUDICATION_DRAFT_FIELDS:
        _bad('adjudication draft contains unknown fields')
    if 'kind' in draft and draft['kind'] != 'ADJUDICATION':
        _bad('adjudication draft kind must be ADJUDICATION')
    if 'version' in draft and (
            type(draft['version']) is not int or draft['version'] != 1):
        _bad('adjudication draft version must be 1')

    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    _require_finding(context, finding_id)
    if 'finding_id' in draft and draft['finding_id'] != finding_id:
        _bad('adjudication draft names another finding')
    if 'run_id' in draft and draft['run_id'] != context['run_id']:
        _bad('adjudication draft names another run')

    record = attribution_store.create_adjudication(
        Path(context['run_dir']), finding_id,
        comparison=draft.get('comparison'),
        record_id=draft.get('id'),
        actor=draft.get('actor'),
        created_at=draft.get('created_at'),
        decision=draft.get('decision'),
        rationale=draft.get('rationale'),
        evidence_refs=draft.get('evidence_refs'),
        supersedes=draft.get('supersedes'),
        review_refs=draft.get('review_refs'),
    )
    return _record_result(record)


def attribution_overview(*, finding_id=None, project=None, output=None,
                         run_id=None, cwd=None, environ=None):
    """Return read-only per-finding statuses and isolated error records.

    ``finding_id`` restricts the result to one finding.  Without it, every
    finding in the validated run state is enumerated in numeric order.  A
    corrupt finding never hides valid findings: its fixed error code and
    message are returned in ``data.errors`` and the caller's envelope fails.
    """
    if finding_id is not None:
        _check_finding_id(finding_id)
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    run_dir = Path(context['run_dir'])
    state_findings = context['state'].get('findings', {})
    if finding_id is not None:
        if finding_id not in state_findings:
            _missing('the requested finding was not found')
        finding_ids = [finding_id]
    else:
        finding_ids = sorted(state_findings, key=_finding_sort_key)

    findings = []
    errors = []
    for current_id in finding_ids:
        try:
            status = attribution_store.attribution_status(
                run_dir, current_id)
        except CommandError as exc:
            errors.append({
                'finding_id': current_id,
                'code': exc.code,
                'message': exc.message,
            })
        except OSError:
            # A per-finding unreadable record must not discard the statuses of
            # unrelated findings.  Keep the message fixed and path-free.
            errors.append({
                'finding_id': current_id,
                'code': 'IO_ERROR',
                'message': 'attribution status could not be read',
            })
        except (ValueError, KeyError, TypeError):
            errors.append({
                'finding_id': current_id,
                'code': 'STATE_CONFLICT',
                'message': 'attribution status could not be derived',
            })
        else:
            findings.append(status)

    human_pending = [
        item['finding_id'] for item in findings
        if item.get('review_state') == 'ATTRIBUTION_CONFLICT'
        and item.get('human_pending') is True
    ]
    needs_review = [
        item['finding_id'] for item in findings
        if item.get('review_state') in ('PENDING', 'STALE')
        and item.get('needs_review') is True
    ]
    unresolved = [
        item['finding_id'] for item in findings
        if item.get('review_state') == 'UNDETERMINED'
        and item.get('unresolved') is True
    ]
    by_state = {review_state: 0 for review_state in _REVIEW_STATE_ORDER}
    for item in findings:
        review_state = item.get('review_state')
        if review_state in by_state:
            by_state[review_state] += 1
    return {
        'run_id': context['run_id'],
        'findings': findings,
        'human_pending': human_pending,
        'needs_review': needs_review,
        'unresolved': unresolved,
        'counts': {
            'findings': len(findings),
            'checked': len(finding_ids),
            'human_pending': len(human_pending),
            'needs_review': len(needs_review),
            'unresolved': len(unresolved),
            'errors': len(errors),
            'by_state': by_state,
        },
        'errors': errors,
    }


def help_data():
    """Return machine-readable help that names every attribution verb."""
    commands = ['record', 'compare', 'adjudicate', 'status']
    return {
        'command': 'attribution',
        'usage': (
            'rtc.py attribution {record,compare,adjudicate,status} '
            '[options]'),
        'commands': commands,
        'details': {
            name: _HELP_DESCRIPTIONS[name] for name in commands
        },
    }


__all__ = [
    'MAX_ATTRIBUTION_INPUT_BYTES',
    'adjudicate',
    'attribution_overview',
    'compare_opinions',
    'help_data',
    'record_opinion',
]

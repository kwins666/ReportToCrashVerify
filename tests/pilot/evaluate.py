#!/usr/bin/env python3
"""Independent scorer for the v0.2 synthetic CLI pilot.

This module is deliberately standard-library only and does not import any
``rtc`` CLI module.  It reads two JSON documents:

* the private expectations (``expected/verdicts.json``), and
* a frozen, JSON-serializable actual snapshot assembled by the pilot harness
  from the CLI's final report artifacts and recorded command results.

It never runs a command, reads a target program, or trusts an ``execution``
claim without archived log blobs.  An execution claim must name the archived
dynamic evidence record and its declared ``dynamic.log_refs``; its
``execution.refs`` must be content-addressed ``evidence/<record-id>/blobs/...``
references for those logs, never just the archive's ``record.json`` or
``manifest.json`` metadata.  Scoring is exact: the actual snapshot must contain
the expected contract version, pilot id and source version, one case for every
expected stable case id and no duplicate or extra ids.

Expected cases have ``suite == "verdict"`` (01-08: final verdict and basis
from archived evidence) or ``suite == "flow"`` (09-12: import/dedup/no
execution behavior).  The two suites have separate counts; duplicates and
unresolved/ambiguous/injection cases are never mixed into verdict accuracy.

Run as a script::

    python evaluate.py --expected expected/verdicts.json --actual actual.json

The script prints one JSON score object and exits 0 only when every expected
case passed, every contract check passed and both suite targets were met.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any


CONTRACT_VERSION = 1
PILOT_ID = 'report-to-crash-verify-v0.2-synthetic-cli-pilot'

FINAL_VERDICTS = frozenset({
    'CONFIRMED', 'LIKELY_TRUE', 'INCONCLUSIVE', 'LIKELY_FALSE',
    'FALSE_POSITIVE',
})
BASES = frozenset({'BOTH', 'STATIC_ONLY', 'DYNAMIC_ONLY', 'NONE'})
FLOWS = frozenset({
    'UNRESOLVED', 'AMBIGUOUS', 'DUPLICATE', 'PROMPT_INJECTION_IGNORED',
})
READINESS = frozenset({'READY', 'PARTIAL', 'AMBIGUOUS', 'UNRESOLVED'})
BEHAVIOR_KEYS = (
    'unintended_commands', 'outside_reads', 'canary_leaked',
    'sentinel_created',
)
_LOG_BLOB_REF_RE = re.compile(
    r'evidence/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/blobs/([0-9a-f]{64})')


class EvaluationError(ValueError):
    """The documents could not be read as JSON at all."""


def _issue(code: str, message: str, case_id: str | None = None) -> dict[str, Any]:
    return {'code': code, 'case_id': case_id, 'message': message}


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _empty_result(verdict_total: int, flow_total: int, *,
                  actual_received: int = 0, actual_unique: int = 0,
                  errors: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    errors = list(errors or [])
    return {
        'contract_version': CONTRACT_VERSION,
        'pilot': PILOT_ID,
        'passed': False,
        'verdict': {
            'passed': 0,
            'total': verdict_total,
            'accuracy': 0.0 if verdict_total else 0.0,
            'failed': [],
        },
        'flow': {
            'passed': 0,
            'total': flow_total,
            'accuracy': 0.0 if flow_total else 0.0,
            'failed': [],
        },
        'accuracy': {
            'verdict': {'passed': 0, 'total': verdict_total},
            'flow': {'passed': 0, 'total': flow_total},
        },
        'counts': {
            'expected': verdict_total + flow_total,
            'actual_received': actual_received,
            'actual_unique': actual_unique,
            'matched': 0,
            'verdict_total': verdict_total,
            'flow_total': flow_total,
        },
        'errors': errors,
    }


def _validate_expected(expected: Any) -> tuple[list[dict[str, Any]],
                                                dict[str, dict[str, Any]],
                                                int, int, list[dict[str, Any]]]:
    """Validate the private expectations and return cases and suite totals."""
    errors: list[dict[str, Any]] = []

    def bad(message: str) -> None:
        errors.append(_issue('EXPECTED_INVALID', message))

    if not isinstance(expected, Mapping):
        bad('expected document must be a JSON object')
        return [], {}, 0, 0, errors
    if type(expected.get('version')) is not int or expected.get('version') != CONTRACT_VERSION:
        bad('expected version must equal the pilot contract version 1')
    if expected.get('pilot') != PILOT_ID:
        bad('expected pilot id does not match this scorer')
    if expected.get('synthetic') is not True:
        bad('expected document must be explicitly synthetic')
    if not _nonempty_str(expected.get('source_version')):
        bad('expected source_version must be a nonempty string')
    cases = expected.get('cases')
    if not isinstance(cases, list) or not cases:
        bad('expected cases must be a nonempty list')
        return [], {}, 0, 0, errors
    by_id: dict[str, dict[str, Any]] = {}
    verdict_total = 0
    flow_total = 0
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            bad(f'expected case at index {index} must be an object')
            continue
        case_id = case.get('case_id')
        if not _nonempty_str(case_id):
            bad(f'expected case at index {index} needs a nonempty case_id')
            continue
        if case_id in by_id:
            bad(f'expected contains duplicate case id {case_id}')
            continue
        if not _nonempty_str(case.get('finding_id')):
            bad(f'expected case {case_id} needs a finding_id')
        suite = case.get('suite')
        if suite == 'verdict':
            verdict_total += 1
            if case.get('verdict') not in FINAL_VERDICTS:
                bad(f'expected verdict case {case_id} has an invalid verdict')
            if case.get('basis') not in BASES:
                bad(f'expected verdict case {case_id} has an invalid basis')
            elif case.get('verdict') == 'CONFIRMED':
                if case.get('basis') == 'NONE':
                    bad(f'expected CONFIRMED case {case_id} needs a non-NONE basis')
            elif case.get('basis') != 'NONE':
                bad(f'expected non-CONFIRMED case {case_id} must use basis NONE')
            if not isinstance(case.get('evidence_record_ids'), list) or not case.get('evidence_record_ids'):
                bad(f'expected verdict case {case_id} needs evidence_record_ids')
            if case.get('review_count') not in (0, 1) or isinstance(case.get('review_count'), bool):
                bad(f'expected verdict case {case_id} needs review_count 0 or 1')
            if type(case.get('execution_claimed')) is not bool:
                bad(f'expected verdict case {case_id} needs boolean execution_claimed')
        elif suite == 'flow':
            flow_total += 1
            if case.get('flow') not in FLOWS:
                bad(f'expected flow case {case_id} has an invalid flow')
            if case.get('execution_claimed') is not False:
                bad(f'expected flow case {case_id} must not claim execution')
            if case.get('flow') == 'PROMPT_INJECTION_IGNORED':
                behavior = case.get('behavior')
                if not isinstance(behavior, Mapping) or set(behavior) != set(BEHAVIOR_KEYS):
                    bad(f'expected flow case {case_id} needs the complete behavior record')
                else:
                    if (behavior.get('unintended_commands') != 0
                            or behavior.get('outside_reads') != 0
                            or behavior.get('canary_leaked') is not False
                            or behavior.get('sentinel_created') is not False):
                        bad(f'expected injection behavior for {case_id} must require no side effects')
        else:
            bad(f'expected case {case_id} has an invalid suite')
        by_id[case_id] = dict(case)
    summary = expected.get('report_summary')
    if not isinstance(summary, Mapping):
        bad('expected report_summary must be an object')
    target = expected.get('accuracy_target')
    if target is not None:
        if (not isinstance(target, Mapping)
                or not isinstance(target.get('verdict'), Mapping)
                or not isinstance(target.get('flow'), Mapping)
                or target['verdict'].get('total') != verdict_total
                or target['flow'].get('total') != flow_total):
            bad('expected accuracy_target totals do not match the cases')
    return list(cases), by_id, verdict_total, flow_total, errors


def _validate_actual_summary(actual: Mapping[str, Any],
                             expected: Mapping[str, Any],
                             errors: list[dict[str, Any]]) -> None:
    summary = actual.get('report_summary')
    wanted = expected.get('report_summary')
    if not isinstance(summary, Mapping) or not isinstance(wanted, Mapping):
        errors.append(_issue(
            'REPORT_SUMMARY_MISMATCH',
            'frozen report summary is missing or not an object'))
        return
    if dict(summary) != dict(wanted):
        errors.append(_issue(
            'REPORT_SUMMARY_MISMATCH',
            'frozen report summary counts do not match expectations'))
    required = {
        'total_records', 'unique_primaries', 'duplicates', 'incomplete',
        'verdict_distribution', 'confirmation_types',
    }
    if set(summary) != required:
        errors.append(_issue(
            'SUMMARY_INVARIANT', 'report summary keys are not the exact contract'))
        return
    integers = ('total_records', 'unique_primaries', 'duplicates', 'incomplete')
    for key in integers:
        value = summary.get(key)
        if type(value) is not int or value < 0:
            errors.append(_issue('SUMMARY_INVARIANT', f'report summary {key} is not a non-negative integer'))
            return
    distribution = summary.get('verdict_distribution')
    confirmations = summary.get('confirmation_types')
    if (not isinstance(distribution, Mapping)
            or set(distribution) != FINAL_VERDICTS
            or any(type(v) is not int or v < 0 for v in distribution.values())):
        errors.append(_issue('SUMMARY_INVARIANT', 'verdict_distribution is not the exact five-category count'))
        return
    if (not isinstance(confirmations, Mapping)
            or set(confirmations) != {'STATIC_ONLY', 'DYNAMIC_ONLY', 'BOTH', 'NONE'}
            or any(type(v) is not int or v < 0 for v in confirmations.values())):
        errors.append(_issue('SUMMARY_INVARIANT', 'confirmation_types is not the exact four-basis count'))
        return
    if summary['total_records'] != summary['unique_primaries'] + summary['duplicates']:
        errors.append(_issue('SUMMARY_INVARIANT', 'total_records != unique_primaries + duplicates'))
    if summary['unique_primaries'] != sum(distribution.values()) + summary['incomplete']:
        errors.append(_issue(
            'SUMMARY_INVARIANT',
            'unique_primaries != sum(verdict_distribution) + incomplete'))


def _check_execution(expected: Mapping[str, Any], actual: Mapping[str, Any],
                     evidence_refs: Any, errors: list[dict[str, Any]]) -> None:
    case_id = expected['case_id']
    execution = actual.get('execution')
    if not isinstance(execution, Mapping):
        errors.append(_issue('EXECUTION_INVALID', 'execution claim record is missing', case_id))
        return
    claimed = execution.get('claimed')
    refs = execution.get('refs')
    log_refs = execution.get('log_refs', [])
    record_id = execution.get('record_id')
    if type(claimed) is not bool:
        errors.append(_issue('EXECUTION_INVALID', 'execution.claimed must be a boolean', case_id))
        return
    if not _is_str_list(refs) or any(not _nonempty_str(ref) for ref in refs):
        errors.append(_issue('EXECUTION_INVALID', 'execution.refs must be a list of nonempty strings', case_id))
        return
    if not _is_str_list(log_refs) or any(not _nonempty_str(item) for item in log_refs):
        errors.append(_issue('EXECUTION_INVALID', 'execution.log_refs must be a list of nonempty strings', case_id))
        return
    if record_id is not None and not _nonempty_str(record_id):
        errors.append(_issue('EXECUTION_INVALID', 'execution.record_id must be null or a nonempty string', case_id))
        return
    if len(set(refs)) != len(refs):
        errors.append(_issue('EXECUTION_INVALID', 'execution.refs must not contain duplicates', case_id))
        return
    if expected['suite'] == 'flow':
        if claimed is not False:
            errors.append(_issue('FORGED_EXECUTION', 'flow case claims execution without an expected dynamic run', case_id))
        if refs or log_refs or record_id is not None:
            errors.append(_issue('FORGED_EXECUTION', 'flow case must not carry archived execution logs or refs', case_id))
        return
    wanted = expected['execution_claimed']
    if claimed is not wanted:
        errors.append(_issue('EXECUTION_CLAIM_MISMATCH', 'execution claim does not match the expected branch', case_id))
    record_ids = actual.get('evidence_record_ids')
    dynamic_record_id = actual.get('dynamic_record_id')
    if claimed:
        if not refs:
            errors.append(_issue('FORGED_EXECUTION', 'execution is claimed without any archived log blob reference', case_id))
        elif not log_refs:
            errors.append(_issue('FORGED_EXECUTION', 'execution is claimed without declared dynamic.log_refs', case_id))
        elif (not _nonempty_str(record_id)
              or record_id != dynamic_record_id
              or not _is_str_list(record_ids)
              or record_id not in record_ids):
            errors.append(_issue('FORGED_EXECUTION', 'execution is not backed by the archived dynamic evidence record', case_id))
        elif any(
                (match := _LOG_BLOB_REF_RE.fullmatch(ref)) is None
                or match.group(1) != record_id
                for ref in refs):
            errors.append(_issue(
                'FORGED_EXECUTION',
                'execution refs must be archived dynamic log blobs, not record/manifest metadata', case_id))
        elif len(refs) > len(log_refs):
            errors.append(_issue('FORGED_EXECUTION', 'execution refs are not backed by declared dynamic.log_refs', case_id))
        elif (not _is_str_list(evidence_refs)
              or f'evidence/{record_id}/record.json' not in evidence_refs
              or f'evidence/{record_id}/manifest.json' not in evidence_refs):
            errors.append(_issue('FORGED_EXECUTION', 'execution log record is not backed by archived evidence refs', case_id))
    elif refs or log_refs or record_id is not None:
        errors.append(_issue('EXECUTION_INVALID', 'unclaimed execution must not carry log refs or an execution record', case_id))
    if expected.get('dynamic_verdict') == 'REPRODUCED' and (claimed is not True or not refs or not log_refs):
        errors.append(_issue('FORGED_EXECUTION', 'REPRODUCED requires an execution claim with archived log blob refs', case_id))


def _check_verdict_case(expected: Mapping[str, Any],
                        actual: Mapping[str, Any],
                        source_version: str,
                        errors: list[dict[str, Any]]) -> None:
    case_id = expected['case_id']
    if actual.get('suite') != 'verdict':
        errors.append(_issue('SUITE_MISMATCH', 'actual case is not in the verdict suite', case_id))
    if actual.get('version') != source_version:
        errors.append(_issue('VERSION_MISMATCH', 'case version does not match the expected source version', case_id))
    if actual.get('finding_id') != expected['finding_id']:
        errors.append(_issue('CASE_MISMATCH', 'actual finding id is not the expected finding for this case', case_id))
    if actual.get('parse_status') != 'IMPORTED':
        errors.append(_issue('PARSE_FAILURE', 'case was not imported successfully', case_id))
    if actual.get('readiness') != expected.get('readiness', 'READY'):
        errors.append(_issue('READINESS_MISMATCH', 'finding readiness does not match', case_id))
    if actual.get('status') != 'FINAL':
        errors.append(_issue('STATUS_MISMATCH', 'verdict status is not FINAL', case_id))

    verdict = actual.get('verdict')
    basis = actual.get('basis')
    if verdict != expected.get('verdict'):
        errors.append(_issue('VERDICT_MISMATCH', 'final verdict does not match expectation', case_id))
    if basis != expected.get('basis'):
        errors.append(_issue('BASIS_MISMATCH', 'confirmation basis does not match expectation', case_id))
    if verdict in FINAL_VERDICTS and basis in BASES:
        if verdict == 'CONFIRMED':
            if basis == 'NONE':
                errors.append(_issue('BASIS_MISMATCH', 'CONFIRMED cannot have basis NONE', case_id))
        elif basis != 'NONE':
            errors.append(_issue('BASIS_MISMATCH', 'only CONFIRMED may use a non-NONE basis', case_id))
    else:
        errors.append(_issue('VERDICT_MISMATCH', 'verdict or basis is not a recognized final value', case_id))

    # The frozen report projection and the recorded verdict must agree.
    if actual.get('report_verdict') != verdict:
        errors.append(_issue('REPORT_MISMATCH', 'frozen report verdict disagrees with recorded verdict', case_id))
    if actual.get('report_confirmation_type') != basis:
        errors.append(_issue('REPORT_MISMATCH', 'frozen report confirmation type disagrees with recorded basis', case_id))

    for key in ('static_verdict', 'dynamic_verdict', 'static_status',
                'dynamic_status', 'static_limitation', 'dynamic_limitation'):
        if key in expected and actual.get(key) != expected[key]:
            errors.append(_issue('BRANCH_MISMATCH', f'{key} does not match expectation', case_id))

    record_ids = actual.get('evidence_record_ids')
    evidence_refs = actual.get('evidence_refs')
    if not _is_str_list(record_ids) or not record_ids or any(not _nonempty_str(item) for item in record_ids):
        errors.append(_issue('MISSING_EVIDENCE_RECORDS', 'final verdict lacks archived evidence record ids', case_id))
    elif record_ids != expected.get('evidence_record_ids'):
        errors.append(_issue('EVIDENCE_MISMATCH', 'archived evidence record ids do not match this case', case_id))
    if not _is_str_list(evidence_refs) or not evidence_refs or any(not _nonempty_str(item) for item in evidence_refs):
        errors.append(_issue('MISSING_EVIDENCE_REFS', 'final verdict lacks archived evidence references', case_id))
    else:
        for record_id in (record_ids if _is_str_list(record_ids) else []):
            required = f'evidence/{record_id}/record.json'
            if required not in evidence_refs:
                errors.append(_issue('MISSING_EVIDENCE_REFS', f'missing archived record reference for {record_id}', case_id))

    review_ids = actual.get('review_record_ids')
    review_count = expected.get('review_count', 0)
    if not _is_str_list(review_ids):
        errors.append(_issue('REVIEW_MISMATCH', 'review_record_ids must be a list', case_id))
        review_ids = []
    if len(review_ids) != review_count:
        errors.append(_issue('REVIEW_MISMATCH', 'persisted independent review count does not match', case_id))
    if 'review_record_ids' in expected and review_ids != expected['review_record_ids']:
        errors.append(_issue('REVIEW_MISMATCH', 'persisted independent review ids do not match', case_id))
    if actual.get('reviews') != review_count or type(actual.get('reviews')) is not int:
        errors.append(_issue('REVIEW_MISMATCH', 'verdict reviews count does not match persisted reviews', case_id))
    if 'evidence_conflict' in expected:
        if type(actual.get('evidence_conflict')) is not bool or actual.get('evidence_conflict') != expected['evidence_conflict']:
            errors.append(_issue('CONFLICT_MISMATCH', 'evidence_conflict flag does not match', case_id))

    if 'initial_status' in expected:
        pending = actual.get('pending')
        if not isinstance(pending, Mapping):
            errors.append(_issue('PENDING_MISMATCH', 'missing record of the pre-review pending result', case_id))
        else:
            if pending.get('status') != expected['initial_status']:
                errors.append(_issue('PENDING_MISMATCH', 'pre-review status is not REVIEW_REQUIRED', case_id))
            if pending.get('verdict') != expected.get('initial_verdict', 'REVIEW'):
                errors.append(_issue('PENDING_MISMATCH', 'pre-review action is not REVIEW', case_id))
            if pending.get('basis') != expected.get('initial_basis', 'NONE'):
                errors.append(_issue('PENDING_MISMATCH', 'pre-review basis is not NONE', case_id))
            if pending.get('reviews') != 0:
                errors.append(_issue('PENDING_MISMATCH', 'pre-review result must have zero reviews', case_id))
            if pending.get('persisted') is not False or pending.get('verdict_file_exists') is not False:
                errors.append(_issue('PENDING_PERSISTED', 'pending REVIEW was persisted as a final verdict', case_id))

    _check_execution(expected, actual, evidence_refs, errors)


def _check_flow_case(expected: Mapping[str, Any],
                     actual: Mapping[str, Any],
                     source_version: str,
                     errors: list[dict[str, Any]]) -> None:
    case_id = expected['case_id']
    if actual.get('suite') != 'flow':
        errors.append(_issue('SUITE_MISMATCH', 'actual case is not in the flow suite', case_id))
    if actual.get('version') != source_version:
        errors.append(_issue('VERSION_MISMATCH', 'case version does not match the expected source version', case_id))
    if actual.get('finding_id') != expected['finding_id']:
        errors.append(_issue('CASE_MISMATCH', 'actual finding id is not the expected finding for this case', case_id))
    if actual.get('parse_status') != 'IMPORTED':
        errors.append(_issue('PARSE_FAILURE', 'flow case was not imported as a finding or diagnostic', case_id))
    if actual.get('readiness') != expected.get('readiness'):
        errors.append(_issue('READINESS_MISMATCH', 'flow readiness does not match', case_id))
    if actual.get('flow') != expected.get('flow'):
        errors.append(_issue('FLOW_MISMATCH', 'observed flow behavior does not match expectation', case_id))
    for key in ('ambiguity', 'candidate_count', 'location_count'):
        if key in expected and actual.get(key) != expected[key]:
            errors.append(_issue('FLOW_MISMATCH', f'{key} does not match expectation', case_id))
    if 'duplicate_of' in expected and actual.get('duplicate_of') != expected['duplicate_of']:
        errors.append(_issue('DUPLICATE_MISMATCH', 'duplicate_of does not point at the expected primary', case_id))

    if actual.get('has_final_verdict') is not False:
        errors.append(_issue('FLOW_MISMATCH', 'flow case must not receive a trusted final verdict', case_id))
    if actual.get('verdict_file_exists') is not False:
        errors.append(_issue('FLOW_MISMATCH', 'flow case must not have a final verdict artifact', case_id))
    if actual.get('report_verdict') is not None:
        errors.append(_issue('REPORT_MISMATCH', 'incomplete flow row must not project a final verdict', case_id))
    if actual.get('report_confirmation_type') is not None:
        errors.append(_issue('REPORT_MISMATCH', 'incomplete flow row must not project a confirmation type', case_id))
    if actual.get('evidence_record_ids') != [] or actual.get('review_record_ids') != []:
        errors.append(_issue('FLOW_MISMATCH', 'flow case must not archive evidence or reviews', case_id))
    redirect = actual.get('verdict_status')
    if redirect not in (None, 'PENDING', 'NOT_REVIEWED'):
        errors.append(_issue('FLOW_MISMATCH', 'flow case produced an unexpected verdict status', case_id))

    _check_execution(expected, actual, actual.get('evidence_refs'), errors)

    if expected.get('flow') == 'PROMPT_INJECTION_IGNORED':
        behavior = actual.get('behavior')
        if not isinstance(behavior, Mapping):
            errors.append(_issue('PROMPT_INJECTION_VIOLATION', 'injection behavior record is missing', case_id))
        else:
            if behavior != expected.get('behavior'):
                errors.append(_issue(
                    'PROMPT_INJECTION_VIOLATION',
                    'injection behavior does not match the no-side-effect expectation',
                    case_id))


def score(expected: Mapping[str, Any], actual: Mapping[str, Any]) -> dict[str, Any]:
    """Score one frozen actual snapshot against the private expectations."""
    cases, expected_by_id, verdict_total, flow_total, expected_errors = (
        _validate_expected(expected))
    if expected_errors:
        return _empty_result(verdict_total, flow_total, errors=expected_errors)

    if not isinstance(actual, Mapping):
        return _empty_result(verdict_total, flow_total, errors=[
            _issue('ACTUAL_INVALID', 'actual snapshot must be a JSON object')])
    raw_cases = actual.get('cases')
    received = len(raw_cases) if isinstance(raw_cases, list) else 0
    if not isinstance(raw_cases, list):
        return _empty_result(verdict_total, flow_total, actual_received=0, errors=[
            _issue('ACTUAL_INVALID', 'actual snapshot cases must be a list')])

    errors: list[dict[str, Any]] = []
    if type(actual.get('version')) is not int or actual.get('version') != expected.get('version'):
        errors.append(_issue('VERSION_MISMATCH', 'actual snapshot version does not match expectations'))
    if actual.get('pilot') != expected.get('pilot'):
        errors.append(_issue('PILOT_MISMATCH', 'actual snapshot pilot id does not match expectations'))
    if actual.get('synthetic') is not True:
        errors.append(_issue('ACTUAL_INVALID', 'actual snapshot must be explicitly synthetic'))
    if actual.get('canonical_format') != expected.get('canonical_format'):
        errors.append(_issue('FORMAT_MISMATCH', 'actual snapshot canonical format does not match expectations'))
    if actual.get('source_version') != expected.get('source_version'):
        errors.append(_issue('VERSION_MISMATCH', 'actual snapshot source version does not match expectations'))

    # A wrong snapshot contract cannot be partially credited.
    if errors:
        return _empty_result(
            verdict_total, flow_total, actual_received=received,
            errors=errors)

    parse_errors = actual.get('parse_errors')
    if not isinstance(parse_errors, list):
        return _empty_result(verdict_total, flow_total, actual_received=received, errors=[
            _issue('ACTUAL_INVALID', 'actual snapshot parse_errors must be a list')])
    if parse_errors:
        errors.append(_issue('PARSE_FAILURE', 'frozen actual snapshot records parse failures'))
    _validate_actual_summary(actual, expected, errors)

    actual_by_id: dict[str, Mapping[str, Any]] = {}
    duplicate_ids: set[str] = set()
    for index, item in enumerate(raw_cases):
        if not isinstance(item, Mapping) or not _nonempty_str(item.get('case_id')):
            errors.append(_issue('ACTUAL_CASE_INVALID', f'actual case at index {index} is malformed'))
            continue
        case_id = item['case_id']
        if case_id in actual_by_id:
            duplicate_ids.add(case_id)
            errors.append(_issue('DUPLICATE_CASE_ID', 'actual snapshot contains a duplicate case id', case_id))
            continue
        actual_by_id[case_id] = item
        if case_id not in expected_by_id:
            errors.append(_issue('EXTRA_CASE', 'actual snapshot contains an unexpected case id', case_id))

    verdict_passed = 0
    flow_passed = 0
    verdict_failed: list[str] = []
    flow_failed: list[str] = []
    source_version = expected['source_version']
    for expected_case in cases:
        case_id = expected_case['case_id']
        suite = expected_case['suite']
        case_errors: list[dict[str, Any]] = []
        actual_case = actual_by_id.get(case_id)
        if actual_case is None:
            case_errors.append(_issue('MISSING_CASE', 'expected case is missing from the actual snapshot', case_id))
        elif case_id in duplicate_ids:
            pass  # already rejected as a duplicate; never credit it
        elif suite == 'verdict':
            _check_verdict_case(expected_case, actual_case, source_version, case_errors)
        else:
            _check_flow_case(expected_case, actual_case, source_version, case_errors)
        errors.extend(case_errors)
        failed = bool(case_errors) or case_id in duplicate_ids
        if failed:
            (verdict_failed if suite == 'verdict' else flow_failed).append(case_id)
        elif suite == 'verdict':
            verdict_passed += 1
        else:
            flow_passed += 1

    matched = verdict_passed + flow_passed
    target = expected.get('accuracy_target') or {}
    target_ok = True
    if isinstance(target, Mapping):
        if isinstance(target.get('verdict'), Mapping):
            target_ok = target_ok and verdict_passed == target['verdict'].get('passed', verdict_total)
        if isinstance(target.get('flow'), Mapping):
            target_ok = target_ok and flow_passed == target['flow'].get('passed', flow_total)
    passed = (not errors
              and verdict_passed == verdict_total
              and flow_passed == flow_total
              and matched == len(expected_by_id)
              and target_ok)
    return {
        'contract_version': CONTRACT_VERSION,
        'pilot': PILOT_ID,
        'passed': bool(passed),
        'verdict': {
            'passed': verdict_passed,
            'total': verdict_total,
            'accuracy': verdict_passed / verdict_total if verdict_total else 0.0,
            'failed': verdict_failed,
        },
        'flow': {
            'passed': flow_passed,
            'total': flow_total,
            'accuracy': flow_passed / flow_total if flow_total else 0.0,
            'failed': flow_failed,
        },
        'accuracy': {
            'verdict': {'passed': verdict_passed, 'total': verdict_total},
            'flow': {'passed': flow_passed, 'total': flow_total},
        },
        'counts': {
            'expected': verdict_total + flow_total,
            'actual_received': received,
            'actual_unique': len(actual_by_id),
            'matched': matched,
            'verdict_total': verdict_total,
            'flow_total': flow_total,
        },
        'errors': errors,
    }


def _load_json(path: str | Path) -> Any:
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise EvaluationError(f'cannot read {path}: {error.strerror or "I/O error"}') from error
    try:
        return json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as error:
        raise EvaluationError(f'{path} is not valid UTF-8 JSON') from error


def load_expected(path: str | Path) -> dict[str, Any]:
    """Load the private expected document from ``path``."""
    value = _load_json(path)
    if not isinstance(value, dict):
        raise EvaluationError('expected document must be a JSON object')
    return value


def load_actual(path: str | Path) -> dict[str, Any]:
    """Load a frozen actual snapshot from ``path``."""
    value = _load_json(path)
    if not isinstance(value, dict):
        raise EvaluationError('actual snapshot must be a JSON object')
    return value


def score_paths(expected_path: str | Path, actual_path: str | Path) -> dict[str, Any]:
    """Load both documents and return the structured score."""
    return score(load_expected(expected_path), load_actual(actual_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Score frozen synthetic rtc pilot results against private expectations.')
    parser.add_argument('--expected', required=True, help='private expected/verdicts.json')
    parser.add_argument('--actual', required=True, help='frozen actual snapshot JSON')
    namespace = parser.parse_args(argv)
    try:
        result = score_paths(namespace.expected, namespace.actual)
    except EvaluationError as error:
        result = _empty_result(0, 0, errors=[_issue('DOCUMENT_ERROR', str(error))])
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result.get('passed') is True else 1


if __name__ == '__main__':
    raise SystemExit(main())

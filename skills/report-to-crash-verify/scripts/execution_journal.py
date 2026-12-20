"""Durable recovery coordination for in-progress engineering jobs (v0.3 Task 8).

This module preserves conservative recovery semantics without claiming that an
in-memory DockerExecutor can reconcile containers after a process restart.
Existing terminal job validation is still handled by execution_jobs.
"""

from __future__ import annotations

import copy
import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

import execution_budget as _budget
import execution_jobs as _jobs

ACTIVE_STATES = frozenset({
    'AWAITING_APPROVAL', 'PREPARING', 'BUILDING', 'TESTING', 'COLLECTING',
    'CLEANUP_PENDING', 'CANCEL_REQUESTED',
})
RECOVERY_MARKER = 'runtime-recovery.json'
JOURNAL_SCHEMA_VERSION = 2


class ExecutionRecoveryError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


def _private_dir(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and (info.st_mode & 0o777) == 0o700 and info.st_uid == os.geteuid())


def _private_file(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and (info.st_mode & 0o777) == 0o600 and info.st_uid == os.geteuid())


def jobs_dir(run_dir) -> Path:
    return Path(run_dir) / 'execution' / 'jobs'


def journal_path(run_dir, job_id: str) -> Path:
    if not isinstance(job_id, str) or not re.fullmatch(r'job-[0-9a-f]{32}', job_id):
        raise ExecutionRecoveryError('INVALID_JOB_ID', 'job identifier is invalid')
    return jobs_dir(run_dir) / (job_id + '.runtime.json')


def read_journal(run_dir, job_id: str) -> dict:
    path = journal_path(run_dir, job_id)
    if not path.exists():
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_MISSING', 'recovery journal is missing')
    if not _private_file(path):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'recovery journal is unsafe')
    try:
        doc = json.loads(path.read_bytes().decode('utf-8'))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_INVALID', 'recovery journal is invalid') from exc
    if (not isinstance(doc, Mapping)
            or doc.get('schema_version') not in (1, JOURNAL_SCHEMA_VERSION)
            or doc.get('job_id') != job_id or doc.get('run_id') != Path(run_dir).name
            or not isinstance(doc.get('state'), str)):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_INVALID', 'recovery journal is inconsistent')
    return doc


def _save_journal(path: Path, doc: dict) -> None:
    data = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8') + b'\n'
    fd, temp = tempfile.mkstemp(prefix='.recovery-', suffix='.tmp', dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def write_journal(run_dir, job_id: str, *, state: str, plan_id: str | None = None,
                  lease_id: str | None = None, phase: str | None = None,
                  containers: tuple = (), workspace_id: str | None = None,
                  attempt_id: str | None = None,
                  attempt_number: int | None = None) -> dict:
    """Persist a bounded, private intent record before doing external work.

    The record holds identifiers only, never commands, report text or tokens.
    Callers use it to reconcile after restart.  Missing state never fabricates
    evidence.  A stale record is left on disk until a recovery call classifies
    it; no destructive rewrite happens here.
    """
    if state not in ACTIVE_STATES:
        raise ExecutionRecoveryError('INVALID_RECOVERY_STATE', 'recovery state is invalid')
    path = journal_path(run_dir, job_id)
    if not _private_dir(path.parent):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'job directory is missing or unsafe')
    doc = {
        'schema_version': JOURNAL_SCHEMA_VERSION, 'kind': 'rtc-project-job-recovery',
        'job_id': job_id, 'run_id': Path(run_dir).name,
        'state': state, 'plan_id': plan_id, 'lease_id': lease_id,
        'phase': phase,
        'attempt_id': attempt_id,
        'attempt_number': attempt_number,
        'containers': [str(item) for item in containers],
        'workspace_id': workspace_id,
        'resume_allowed': False,
    }
    _save_journal(path, doc)
    return doc


def bind_attempt(run_dir, job_id: str, *, attempt_id: str,
                 attempt_number: int | None, lease_id: str | None,
                 plan_id: str | None, phase: str | None) -> dict:
    """Bind one durable Docker attempt to its v2 recovery journal.

    The binding is conditional on the same run, lease, plan and phase.  A
    newer attempt may replace an older attempt id only within that same
    lease/phase (a controlled retry); a stale lease or phase is rejected.
    """
    if (not isinstance(attempt_id, str)
            or re.fullmatch(r'job-[0-9a-f]{32}', attempt_id) is None):
        raise ExecutionRecoveryError('INVALID_ATTEMPT_ID', 'attempt identifier is invalid')
    doc = read_journal(run_dir, job_id)
    if doc.get('schema_version') != JOURNAL_SCHEMA_VERSION:
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNVERSIONED',
                                     'legacy recovery journal is not identity-bound')
    if (doc.get('lease_id') != lease_id or doc.get('plan_id') != plan_id
            or doc.get('phase') != phase):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_BINDING_MISMATCH',
                                     'attempt does not match its recovery journal')
    doc['attempt_id'] = attempt_id
    doc['attempt_number'] = attempt_number
    _save_journal(journal_path(run_dir, job_id), doc)
    return doc


def clear_journal(run_dir, job_id: str) -> None:
    path = journal_path(run_dir, job_id)
    if path.exists():
        if not _private_file(path):
            raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'recovery journal is unsafe')
        path.unlink()


def _scan_journals(run_dir):
    """Return (valid journals, bounded malformed/unsafe descriptors)."""
    root = jobs_dir(run_dir)
    if not root.exists():
        return [], []
    if not _private_dir(root):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'job directory is unsafe')
    result = []
    errors = []
    for name in sorted(os.listdir(root)):
        if name.endswith('.runtime.json'):
            job_id = name[:-len('.runtime.json')]
            try:
                result.append(read_journal(run_dir, job_id))
            except ExecutionRecoveryError as exc:
                code = (exc.code if re.fullmatch(r'[A-Z][A-Z0-9_]*', exc.code)
                        else 'RECOVERY_JOURNAL_INVALID')
                error = {'code': code}
                if re.fullmatch(r'job-[0-9a-f]{32}', job_id):
                    error['job_id'] = job_id
                errors.append(error)
    return result, errors


def pending_recovery(run_dir) -> list:
    """Return sorted private recovery journals; never follows symlinks."""
    journals, errors = _scan_journals(run_dir)
    if errors:
        code = errors[0].get('code', 'RECOVERY_JOURNAL_INVALID')
        if re.fullmatch(r'[A-Z][A-Z0-9_]*', code) is None:
            code = 'RECOVERY_JOURNAL_INVALID'
        raise ExecutionRecoveryError(code, 'recovery journal is invalid')
    return journals


def reconcile_after_restart(run_dir, *, jobs=None, now=None) -> dict:
    """Report recovery needs without re-authorizing or re-running a job.

    ``jobs`` is an optional ExecutionJobs instance.  Missing executors after a
    restart cannot prove owned container cleanup, so this never fabricated a
    CLEAN result.  A job known complete in the durable terminal registry is
    reported as completed; any leftover journal is then stale and can be
    cleared only after explicit recovery processing.  No ledger or lease
    counters are reset.  This operation is idempotent and never executes
    external programs.
    """
    root = Path(run_dir)
    report = {'valid': True, 'pending': [], 'recovered': [], 'errors': []}
    try:
        journals, errors = _scan_journals(root)
    except ExecutionRecoveryError as exc:
        report['valid'] = False
        report['errors'].append({'code': exc.code})
        return report
    if errors:
        report['valid'] = False
        report['errors'].extend(errors)
    for doc in journals:
        job_id = doc['job_id']
        record = None
        if jobs is not None:
            try:
                record = jobs.get(job_id)
            except Exception:
                report['valid'] = False
                report['errors'].append({'job_id': job_id, 'code': 'JOBS_REGISTRY_UNSAFE'})
                continue
        if record is not None and getattr(record, 'terminal', False):
            report['recovered'].append({'job_id': job_id, 'status': 'TERMINAL'})
            continue
        report['pending'].append({'job_id': job_id, 'state': doc.get('state'),
                                  'phase': doc.get('phase'),
                                  'containers': list(doc.get('containers') or []),
                                  'action': 'RECONCILE_OR_CANCEL'})
    return report


__all__ = ['ExecutionRecoveryError', 'ACTIVE_STATES', 'JOURNAL_SCHEMA_VERSION',
           'read_journal', 'write_journal', 'bind_attempt', 'clear_journal',
           'pending_recovery', 'reconcile_after_restart', 'journal_path']

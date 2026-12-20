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
    if (not isinstance(doc, Mapping) or doc.get('schema_version') != 1
            or doc.get('job_id') != job_id or doc.get('run_id') != Path(run_dir).name
            or not isinstance(doc.get('state'), str)):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_INVALID', 'recovery journal is inconsistent')
    return doc


def write_journal(run_dir, job_id: str, *, state: str, plan_id: str | None = None,
                  lease_id: str | None = None, phase: str | None = None,
                  containers: tuple = (), workspace_id: str | None = None) -> dict:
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
        'schema_version': 1, 'kind': 'rtc-project-job-recovery',
        'job_id': job_id, 'run_id': Path(run_dir).name,
        'state': state, 'plan_id': plan_id, 'lease_id': lease_id,
        'phase': phase,
        'containers': [str(item) for item in containers],
        'workspace_id': workspace_id,
        'resume_allowed': False,
    }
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
    return doc


def clear_journal(run_dir, job_id: str) -> None:
    path = journal_path(run_dir, job_id)
    if path.exists():
        if not _private_file(path):
            raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'recovery journal is unsafe')
        path.unlink()


def pending_recovery(run_dir) -> list:
    """Return sorted private recovery journals; never follows symlinks."""
    root = jobs_dir(run_dir)
    if not root.exists():
        return []
    if not _private_dir(root):
        raise ExecutionRecoveryError('RECOVERY_JOURNAL_UNSAFE', 'job directory is unsafe')
    result = []
    for name in sorted(os.listdir(root)):
        if name.endswith('.runtime.json'):
            job_id = name[:-len('.runtime.json')]
            try:
                result.append(read_journal(run_dir, job_id))
            except ExecutionRecoveryError:
                pass
    return result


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
    journals = pending_recovery(root)
    report = {'valid': True, 'pending': [], 'recovered': [], 'errors': []}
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


def reconcile_with_executor(run_dir, *, job_id, executor, plan, limits,
                            workspace_root=None, now=None) -> dict:
    """Reclaim only a container for a journaled job after a controller restart.

    ``executor`` must be a DockerExecutor.  No plan execution, create, start
    or budget reset is performed.  A missing journal is not authorization to
    touch a container.  The function is idempotent; pending cleanup remains
    visible and can be retried.
    """
    from tools.controller.docker_backend import DockerExecutor
    if type(executor) is not DockerExecutor:
        raise ExecutionRecoveryError('UNTRUSTED_EXECUTOR', 'a Docker executor is required')
    doc = read_journal(run_dir, job_id)
    if doc.get('state') not in ('BUILDING', 'TESTING', 'CANCEL_REQUESTED',
                                 'AWAITING_APPROVAL', 'PREPARING', 'COLLECTING'):
        raise ExecutionRecoveryError('RECOVERY_STATE_INVALID', 'journal state cannot be reconciled')
    result = executor.reconcile_unknown_operation(
        job_id=job_id, plan=plan, limits=limits,
        snapshot_dir=str(Path(run_dir) / 'execution' / 'snapshots' /
                         str(plan.source_sha256).split(':', 1)[-1]),
        owner_token=executor.owner_token)
    code = result.get('cleanup')
    if code == 'CLEAN':
        clear_journal(run_dir, job_id)
    return {'job_id': job_id, 'cleanup': code, 'reconciled': code == 'CLEAN',
            'code': result.get('code'), 'executing': False}


__all__ = ['ExecutionRecoveryError', 'ACTIVE_STATES', 'read_journal',
           'write_journal', 'clear_journal', 'pending_recovery',
           'reconcile_after_restart', 'reconcile_with_executor', 'journal_path']

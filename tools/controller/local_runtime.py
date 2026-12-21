"""Projection from durable ``ExecutionJobs`` into local socket responses.

This is a thin adapter over the trusted execution library. It contains no
approval, budget, retry, probing, isolation or cleanup policy. All of those
remain in ``ExecutionJobs`` and the real executor. The adapter is used by the
manual developer controller only; its successful socket response is not a
Finding verdict or proof of production trust separation.
"""

from __future__ import annotations

from collections.abc import Mapping

from . import local_server

CONTROLLER_NAME = 'rtc-local-development-controller'
GATE_REQUEST = {
    'mode': 'AUTO',
    'environment': 'specified_isolated',
    'authorized': False,
    'isolation_verified': True,
    'test_available': True,
    'service_required': False,
    'service_available': None,
}
_PHASE_FIELDS = ('status', 'ok', 'code', 'outcome', 'outcome_code',
                 'exit_code', 'started', 'cleanup', 'synthetic', 'simulated',
                 'executed_real', 'backend', 'enforcement')


def _phase_view(value):
    if not isinstance(value, Mapping):
        return None
    result = {}
    for key in _PHASE_FIELDS:
        item = value.get(key)
        if item is None:
            continue
        if key in ('ok', 'started', 'synthetic', 'simulated', 'executed_real'):
            if type(item) is not bool:
                continue
        elif key == 'exit_code':
            if type(item) is not int:
                continue
        elif not isinstance(item, str):
            continue
        result[key] = item
    return result


def project_job(snapshot):
    """Return only bounded progress fields from a Job or mapping snapshot."""
    if hasattr(snapshot, 'as_dict'):
        snapshot = snapshot.as_dict()
    if not isinstance(snapshot, Mapping):
        return {'status': 'BLOCKED', 'ok': False, 'executed': False,
                'code': 'EXECUTION_RESULT_INVALID'}
    fields = ('status', 'code', 'ok', 'executed', 'executed_real',
              'simulated', 'synthetic', 'backend', 'job_id', 'run_id',
              'project_id', 'plan_id', 'recipe_id', 'recipe_version',
              'recipe_commands_digest', 'build_key', 'test_key', 'lease_id',
              'workspace_cleanup')
    result = {'controller': CONTROLLER_NAME, 'status': 'BLOCKED',
              'ok': False, 'executed': False, 'executed_real': False}
    for key in fields:
        if key in snapshot and snapshot[key] is not None:
            result[key] = snapshot[key]
    for key in ('synthetic', 'simulated', 'executed_real'):
        if type(result.get(key)) is not bool:
            result[key] = False
    if not isinstance(result.get('status'), str):
        result['status'] = 'BLOCKED'
        result['ok'] = False
    for key in ('build', 'test'):
        view = _phase_view(snapshot.get(key))
        if view is not None:
            result[key] = view
    gaps = snapshot.get('gaps')
    if isinstance(gaps, (list, tuple)):
        result['gaps'] = [item for item in gaps if isinstance(item, str)][:64]
    finding_ids = snapshot.get('finding_ids')
    if isinstance(finding_ids, (list, tuple)):
        result['finding_ids'] = [item for item in finding_ids
                                 if isinstance(item, str)][:128]
    return result


class LocalExecutionBackend:
    """Bind closed socket operations to one trusted ExecutionJobs manager."""

    def __init__(self, *, jobs, principal, run_id, clock):
        if not callable(getattr(jobs, 'submit', None)) \
                or not callable(getattr(jobs, 'cancel', None)) \
                or not callable(getattr(jobs, 'job_id_for', None)):
            raise local_server.LocalControllerServerError(
                'INVALID_BACKEND', 'execution jobs backend is incomplete')
        if not isinstance(principal, str) or not principal \
                or len(principal) > 128:
            raise local_server.LocalControllerServerError(
                'INVALID_BACKEND', 'development principal is invalid')
        if not isinstance(run_id, str) or not run_id or len(run_id) > 128:
            raise local_server.LocalControllerServerError(
                'INVALID_BACKEND', 'development run identity is invalid')
        self._jobs = jobs
        self._principal = principal
        self._run_id = run_id
        self._clock = clock

    def status(self, request):
        return {
            'controller': CONTROLLER_NAME, 'ok': True, 'status': 'READY',
            'available': True, 'executed': False,
        }

    def _now(self):
        return self._clock()

    def _wrong_run(self, request):
        return 'run_id' in request and request['run_id'] != self._run_id

    @staticmethod
    def _denial(status, code, *, finding_ids=(), executed=False):
        return {'controller': CONTROLLER_NAME, 'status': status, 'code': code,
                'ok': False, 'executed': bool(executed),
                'executed_real': False, 'simulated': False,
                'synthetic': False, 'finding_ids': list(finding_ids)}

    def execute(self, request):
        finding_ids = list(request.get('finding_ids') or ())
        if 'intent' in request:
            # The original single-attempt service is not the local job path.
            return self._denial('REJECTED', 'LEGACY_INTENT_UNSUPPORTED',
                                finding_ids=finding_ids)
        if self._wrong_run(request):
            return self._denial('BLOCKED', 'RUN_IDENTITY_MISMATCH',
                                finding_ids=finding_ids)
        try:
            now = self._now()
        except Exception:
            return self._denial('BLOCKED', 'CLOCK_UNAVAILABLE',
                                finding_ids=finding_ids)
        # A raised exception can mean the manager reached a side effect. Let
        # the socket layer close instead of reporting a false not-executed.
        snapshot = self._jobs.submit(
            request['plan_id'], finding_ids, principal=self._principal,
            now=now, mode='auto', gate_request=dict(GATE_REQUEST))
        return project_job(snapshot)

    def cancel(self, request):
        if self._wrong_run(request):
            return self._denial('BLOCKED', 'RUN_IDENTITY_MISMATCH')
        try:
            job_id = self._jobs.job_id_for(request['plan_id'])
        except Exception:
            job_id = None
        if job_id is None:
            return self._denial('BLOCKED', 'UNKNOWN_JOB')
        try:
            now = self._now()
        except Exception:
            return self._denial('BLOCKED', 'CLOCK_UNAVAILABLE')
        snapshot = self._jobs.cancel(job_id, now=now)
        return project_job(snapshot)


__all__ = ['LocalExecutionBackend', 'project_job', 'GATE_REQUEST']

"""Projection from durable ``ExecutionJobs`` into local socket responses.

This is a thin adapter over the trusted execution library. It contains no
approval, budget, retry, probing, isolation or cleanup policy. All of those
remain in ``ExecutionJobs`` and the real executor. The adapter is used by the
manual developer controller only; its successful socket response is not a
Finding verdict or proof of production trust separation.
"""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Mapping
from pathlib import Path

import execution_plan
from tools.controller.approval import ApprovalAuthority
from tools.controller.docker_backend import DockerExecutor, SubprocessRunner
from tools.controller import images as image_catalog_module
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
CONFIG_KEYS = frozenset({
    'schema_version', 'development_only', 'run_id', 'run_dir',
    'workspace_root', 'socket_path', 'state_dir', 'principal',
    'expires_in_seconds', 'admin_max', 'host_capacity', 'image_catalog_path',
    'workspace_capacity_bytes', 'docker_executable', 'docker_host',
})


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


def _inside(path, root):
    try:
        return os.path.commonpath((os.path.realpath(path), os.path.realpath(root))) == os.path.realpath(root)
    except ValueError:
        return False


def load_local_config(path):
    """Read a closed developer runtime configuration without exposing values."""
    try:
        raw = Path(path).read_bytes()
        if len(raw) > 64 * 1024:
            raise ValueError()
        value = json.loads(raw.decode('utf-8'))
    except Exception:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'local controller configuration is unavailable') from None
    if not isinstance(value, dict) or set(value) != CONFIG_KEYS:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'local controller configuration fields are invalid')
    defaults = {'schema_version': 1, 'development_only': True,
                'expires_in_seconds': 900, 'docker_host': None}
    for key, default in defaults.items():
        if key not in value:
            value[key] = default
    if set(value) != CONFIG_KEYS:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'local controller configuration fields are invalid')
    if (type(value['schema_version']) is not int or value['schema_version'] != 1
            or value['development_only'] is not True):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'local controller requires the development-only schema')
    for key in ('run_id', 'principal'):
        if not isinstance(value[key], str) or not value[key] or len(value[key]) > 128:
            raise local_server.LocalControllerServerError(
                'INVALID_CONFIG', 'local controller identity is invalid')
    for key in ('run_dir', 'workspace_root', 'socket_path', 'state_dir',
                'image_catalog_path', 'docker_executable'):
        if not isinstance(value[key], str) or not os.path.isabs(value[key]):
            raise local_server.LocalControllerServerError(
                'INVALID_CONFIG', 'local controller path configuration is invalid')
    if _inside(value['state_dir'], value['workspace_root']) \
            or _inside(value['state_dir'], value['run_dir']):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'controller state must be outside the workspace')
    if _inside(value['socket_path'], value['workspace_root']):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'controller socket must be outside the workspace')
    if not os.path.isdir(value['run_dir']) or not os.path.isdir(value['workspace_root']):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'local controller workspace is unavailable')
    if not os.path.isfile(value['image_catalog_path']):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'trusted image catalog is unavailable')
    if os.path.basename(value['docker_executable']) != 'docker':
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'trusted Docker executable is invalid')
    if value['docker_host'] is not None and (
            not isinstance(value['docker_host'], str)
            or not value['docker_host'].startswith('unix:///')):
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'Docker endpoint must be a local Unix socket')
    for key in ('expires_in_seconds', 'workspace_capacity_bytes'):
        if type(value[key]) is not int or value[key] <= 0:
            raise local_server.LocalControllerServerError(
                'INVALID_CONFIG', 'local controller limit is invalid')
    for key in ('admin_max', 'host_capacity'):
        if not isinstance(value[key], dict):
            raise local_server.LocalControllerServerError(
                'INVALID_CONFIG', 'local controller policy is invalid')
    return value


def _read_run_inputs(run_dir):
    execution = Path(run_dir) / 'execution'
    try:
        raw = (execution / 'config.json').read_bytes()
        if len(raw) > 64 * 1024:
            raise ValueError()
        config = execution_plan.validate_config(json.loads(raw.decode('utf-8')))
        raw = (execution / config['catalog']).read_bytes()
        if len(raw) > 1024 * 1024:
            raise ValueError()
        catalog = execution_plan.validate_catalog(json.loads(raw.decode('utf-8')))
    except Exception:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'trusted run catalog is unavailable') from None
    return catalog, {item['id']: item['path'] for item in catalog['tests']}


def _workspace_capacity_provider(limit_bytes):
    def provider(*, workspace, limits):
        try:
            st = os.statvfs(workspace['path'])
            free = st.f_bavail * st.f_frsize
        except Exception:
            return {'verified': False}
        available = min(limit_bytes, free)
        if type(available) is not int or available < 1:
            return {'verified': False}
        return {'verified': True, 'limit_bytes': available,
                'workspace': workspace['path'], 'dev': workspace['dev'],
                'ino': workspace['ino'], 'mount_type': 'bind'}
    return provider


def build_local_runtime(config, *, clock=None):
    """Compose the explicit development runtime; never called by unit tests."""
    state = Path(config['state_dir'])
    try:
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(state, 0o700)
    except OSError:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'controller state directory is unavailable') from None
    catalog, approved_tests = _read_run_inputs(config['run_dir'])
    try:
        image_catalog = image_catalog_module.validate_catalog(
            json.loads(Path(config['image_catalog_path']).read_text(encoding='utf-8')))
    except Exception:
        raise local_server.LocalControllerServerError(
            'INVALID_CONFIG', 'trusted image catalog is invalid') from None
    try:
        authority = ApprovalAuthority(
            store_dir=str(state / 'approvals'),
            workspace_root=config['workspace_root'])
        path_value = os.environ.get('PATH', '/usr/bin:/bin:/usr/local/bin')
        environment = {'PATH': path_value}
        if config.get('docker_host'):
            environment['DOCKER_HOST'] = config['docker_host']
        runner = SubprocessRunner(
            executable=config['docker_executable'], environment=environment)
        executor = DockerExecutor(
            runner=runner,
            executable=config['docker_executable'],
            workspace_capacity=_workspace_capacity_provider(
                config['workspace_capacity_bytes']),
            owner_token=authority.controller_owner_token())
        # ExecutionJobs accepts only integral trusted-clock readings.
        clock = clock or (lambda: int(__import__('time').time()))
        from execution_jobs import ExecutionJobs
        jobs = ExecutionJobs(
            run_dir=config['run_dir'], workspace_root=config['workspace_root'],
            authority=authority, executor=executor, catalog=catalog,
            approved_tests=approved_tests, image_catalog=image_catalog,
            admin_max=config['admin_max'], host_capacity=config['host_capacity'],
            workspace_capacity=_workspace_capacity_provider(
                config['workspace_capacity_bytes']), clock=clock)
        backend = LocalExecutionBackend(
            jobs=jobs, principal=config['principal'], run_id=config['run_id'],
            clock=clock)
    except Exception:
        raise local_server.LocalControllerServerError(
            'INVALID_RUNTIME', 'local controller runtime could not be composed') from None
    return jobs, executor, backend


def recover_pending_jobs(jobs, run_dir, *, now=None):
    """Reconcile journals left by a previous controller process.

    This delegates only to the reviewed recovery API. It never creates a
    replacement container. Returns a bounded summary; any exception is left
    for the caller to fail closed.
    """
    from execution_journal import pending_recovery
    import time
    if now is None:
        now = int(time.time())
    results = []
    for journal in pending_recovery(run_dir):
        job_id = journal.get('job_id')
        result = jobs.recover_and_finalize(job_id=job_id, now=now)
        if not isinstance(result, Mapping):
            result = {}
        results.append({
            'job_id': job_id,
            'status': result.get('status'),
            'code': result.get('code'),
            'cleanup': result.get('cleanup'),
            'reconciled': result.get('reconciled') is True,
            'settled': result.get('settled') is True,
        })
    return results


__all__ = ['LocalExecutionBackend', 'project_job', 'GATE_REQUEST',
           'load_local_config', 'build_local_runtime', 'CONFIG_KEYS',
           'recover_pending_jobs']

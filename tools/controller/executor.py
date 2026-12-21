"""Immutable executor contract and an explicitly synthetic simulation backend.

The trusted controller talks to execution environments only through the five
:class:`Executor` operations ``probe / prepare / run / cancel / reconcile``.
Plans are frozen :class:`ExecutionPlan` values validated by Task 1; command
strings, argv lists, mappings, environment dictionaries or backend switches
from a caller are never accepted as a plan.  The Docker adapter builds its own
argument lists from the approved plan, verified read-only snapshot and
controller-owned finite limits.  No method in this module spawns a process or
opens a socket.

``SyntheticExecutor`` is a deterministic *simulation* for offline contract
tests and controller plumbing.  Every probe/run/cancel/reconcile result carries
``synthetic: True``, ``backend: "synthetic"``, ``enforcement:
"NONE_SYNTHETIC"`` and ``executed_real: False``.  It performs no isolation and
is never evidence that a test ran or that a boundary was enforced.
"""

from __future__ import annotations

import os
import re
import secrets
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import execution_budget
import execution_plan

RESULT_SCHEMA_VERSION = 1
EXECUTOR_REQUIRED_METHODS = ('probe', 'prepare', 'run', 'cancel', 'reconcile')
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_JOB_ID_RE = re.compile(r'job-[0-9a-f]{32}\Z')
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]+\Z')
_REASON_RE = re.compile(r'[A-Z][A-Z0-9_]+\Z')

# Finite error codes emitted by executor modules.  Raw runner exceptions,
# stderr, paths or daemon diagnostics are never included in a result.
INVALID_PLAN = 'INVALID_PLAN'
INVALID_PREPARED_JOB = 'INVALID_PREPARED_JOB'
INVALID_TIMEOUT = 'INVALID_TIMEOUT'
INVALID_JOB_ID = 'INVALID_JOB_ID'
UNKNOWN_JOB = 'UNKNOWN_JOB'
INVALID_REQUEST = 'INVALID_REQUEST'

SYNTHETIC_ENFORCEMENT = 'NONE_SYNTHETIC'
NOT_VERIFIED_ENFORCEMENT = 'NOT_VERIFIED'
SYNTHETIC_OUTCOMES = (
    'COMPLETED', 'EXECUTION_FAILED', 'TIMEOUT', 'CANCELED', 'CREATE_FAILED',
    'START_FAILED', 'BLOCKED', 'CLEANUP_PENDING',
)


class ExecutorError(ValueError):
    """Stable controller-side executor error with a fixed short message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str) or _CODE_RE.fullmatch(code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ExecutorError definition')
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class ExecutionPlan:
    """Deeply immutable, canonical Task-1 plan passed to an executor."""

    schema_version: int
    plan_id: str
    project_id: str
    run_id: str
    source_sha256: str
    image_digest: str
    platform_os: str
    platform_architecture: str
    recipe_id: str
    test_ids: tuple
    profiles: tuple
    cpu_count: int
    memory_bytes: int
    max_duration_seconds: int
    build_retries: int
    test_retries: int
    policy_version: str

    def __post_init__(self):
        # Revalidate every field even if someone bypasses ``from_plan``.
        try:
            normalized = self.as_plan()
            expected = execution_plan.plan_id(normalized)
        except Exception:
            raise ExecutorError(INVALID_PLAN, 'execution plan is invalid') from None
        if not isinstance(self.plan_id, str) or self.plan_id != expected:
            raise ExecutorError(INVALID_PLAN, 'execution plan identifier is invalid')
        for name in ('test_ids', 'profiles'):
            if type(getattr(self, name)) is not tuple:
                raise ExecutorError(INVALID_PLAN, 'execution plan is not immutable')

    @classmethod
    def from_plan(cls, value):
        """Validate a canonical plan mapping and freeze it; never accepts raw text."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise ExecutorError(INVALID_PLAN, 'execution plan must be a mapping')
        try:
            # validate_plan returns a fresh plain copy; do not mutate caller data.
            normalized = execution_plan.validate_plan(dict(value))
            identifier = execution_plan.plan_id(normalized)
        except Exception:
            raise ExecutorError(INVALID_PLAN, 'execution plan is invalid') from None
        limits = normalized['limits']
        return cls(
            schema_version=normalized['schema_version'],
            plan_id=identifier,
            project_id=normalized['project_id'],
            run_id=normalized['run_id'],
            source_sha256=normalized['source_sha256'],
            image_digest=normalized['image_digest'],
            platform_os=normalized['platform']['os'],
            platform_architecture=normalized['platform']['architecture'],
            recipe_id=normalized['recipe_id'],
            test_ids=tuple(normalized['test_ids']),
            profiles=tuple(normalized['profiles']),
            cpu_count=limits['cpu_count'],
            memory_bytes=limits['memory_bytes'],
            max_duration_seconds=limits['max_duration_seconds'],
            build_retries=limits['build_retries'],
            test_retries=limits['test_retries'],
            policy_version=normalized['policy_version'],
        )

    def as_plan(self):
        """Return a fresh canonical Task-1 mapping (safe for read-only hashing)."""
        return execution_plan.validate_plan({
            'schema_version': self.schema_version,
            'project_id': self.project_id,
            'run_id': self.run_id,
            'source_sha256': self.source_sha256,
            'image_digest': self.image_digest,
            'platform': {
                'os': self.platform_os,
                'architecture': self.platform_architecture,
            },
            'recipe_id': self.recipe_id,
            'test_ids': list(self.test_ids),
            'profiles': list(self.profiles),
            'limits': {
                'cpu_count': self.cpu_count,
                'memory_bytes': self.memory_bytes,
                'max_duration_seconds': self.max_duration_seconds,
                'build_retries': self.build_retries,
                'test_retries': self.test_retries,
            },
            'policy_version': self.policy_version,
        })

    def to_dict(self):
        """JSON-safe public description (contains no commands or secrets)."""
        return {
            'plan_id': self.plan_id,
            'project_id': self.project_id,
            'run_id': self.run_id,
            'source_sha256': self.source_sha256,
            'image_digest': self.image_digest,
            'platform': {
                'os': self.platform_os,
                'architecture': self.platform_architecture,
            },
            'recipe_id': self.recipe_id,
            'test_ids': list(self.test_ids),
            'profiles': list(self.profiles),
            'limits': {
                'cpu_count': self.cpu_count,
                'memory_bytes': self.memory_bytes,
                'max_duration_seconds': self.max_duration_seconds,
                'build_retries': self.build_retries,
                'test_retries': self.test_retries,
            },
            'policy_version': self.policy_version,
        }


@dataclass(frozen=True)
class PreparedJob:
    """Opaque, immutable backend preparation result passed from prepare to run."""

    backend: str
    synthetic: bool
    job_id: str
    plan_id: str
    image_digest: str
    snapshot_dir: str
    limits: Any
    owner_token: str
    container_name: str
    create_argv: tuple
    fixed_command: tuple
    # Recipe-aware phase preparation (Task 6) adds the fixed ordered argv
    # tuple for every step of one build/test phase.  Task-5 single-command
    # jobs leave these at their backward-compatible defaults.
    steps: tuple = ()
    phase: str | None = None
    workspace_dir: str | None = None

    def __post_init__(self):
        if (not isinstance(self.backend, str) or not self.backend
                or not isinstance(self.job_id, str)
                or _JOB_ID_RE.fullmatch(self.job_id) is None
                or not isinstance(self.plan_id, str)
                or _PLAN_ID_RE.fullmatch(self.plan_id) is None
                or type(self.synthetic) is not bool):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')
        if type(self.create_argv) is not tuple or any(
                not isinstance(item, str) or '\x00' in item
                for item in self.create_argv):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')
        if type(self.fixed_command) is not tuple or any(
                not isinstance(item, str) or '\x00' in item
                for item in self.fixed_command):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')
        if type(self.steps) is not tuple or any(
                type(step) is not tuple or not step or any(
                    not isinstance(token, str) or not token or '\x00' in token
                    or len(token) > 256 for token in step)
                for step in self.steps):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')
        if self.phase is not None and self.phase not in ('build', 'test'):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')
        if self.workspace_dir is not None and (
                not isinstance(self.workspace_dir, str)
                or not self.workspace_dir or '\x00' in self.workspace_dir):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is invalid')

    def public_dict(self):
        return {
            'backend': self.backend,
            'synthetic': self.synthetic,
            'job_id': self.job_id,
            'plan_id': self.plan_id,
            'image_digest': self.image_digest,
            'owner_token': self.owner_token,
        }


class Executor(ABC):
    """Trusted execution boundary: probe / prepare / run / cancel / reconcile."""

    required_methods = EXECUTOR_REQUIRED_METHODS
    backend = 'abstract'
    synthetic = False

    @abstractmethod
    def probe(self) -> dict:
        """Report verified environment capabilities without creating a job."""

    @abstractmethod
    def prepare(self, plan: ExecutionPlan, *, snapshot_dir: str,
                limits: execution_budget.Limits) -> PreparedJob:
        """Verify local prerequisites and build an immutable prepared job."""

    @abstractmethod
    def run(self, prepared: PreparedJob, *, timeout_seconds=None) -> dict:
        """Start the prepared job under finite limits and clean up owned state."""

    @abstractmethod
    def cancel(self, job_id: str) -> dict:
        """Cancel one owned job idempotently; never touches unrelated resources."""

    @abstractmethod
    def reconcile(self, job_id: str) -> dict:
        """Reconcile/clean only resources recorded as owned by this controller."""

    @staticmethod
    def require_plan(plan) -> ExecutionPlan:
        if type(plan) is not ExecutionPlan:
            raise ExecutorError(INVALID_PLAN, 'executor requires a frozen execution plan')
        try:
            expected = execution_plan.plan_id(plan.as_plan())
        except Exception:
            raise ExecutorError(INVALID_PLAN, 'execution plan is invalid') from None
        if plan.plan_id != expected:
            raise ExecutorError(INVALID_PLAN, 'execution plan is invalid')
        return plan

    @staticmethod
    def require_limits(limits) -> execution_budget.Limits:
        if type(limits) is not execution_budget.Limits:
            raise ExecutorError('INVALID_LIMITS', 'executor requires resolved finite limits')
        for key, value in limits.as_dict().items():
            if type(value) is not int or value < 0 or (key not in eb_retry_keys() and value < 1):
                raise ExecutorError('INVALID_LIMITS', 'executor requires resolved finite limits')
        return limits

    @staticmethod
    def require_timeout(timeout_seconds) -> int:
        if type(timeout_seconds) is not int or timeout_seconds < 1:
            raise ExecutorError(INVALID_TIMEOUT, 'timeout must be a positive integer number of seconds')
        return timeout_seconds

    @staticmethod
    def require_job_id(job_id) -> str:
        if not isinstance(job_id, str) or _JOB_ID_RE.fullmatch(job_id) is None:
            raise ExecutorError(INVALID_JOB_ID, 'job identifier is invalid')
        return job_id

    def require_prepared(self, prepared) -> PreparedJob:
        if type(prepared) is not PreparedJob:
            raise ExecutorError(INVALID_PREPARED_JOB, 'executor requires a prepared job')
        if (prepared.backend != self.backend
                or prepared.owner_token != self.owner_token):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job belongs to another backend')
        try:
            expected = prepared.limits.as_dict()
        except Exception:
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job limits are invalid') from None
        if any(type(value) is not int or value < 0 for value in expected.values()):
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job limits are invalid')
        return prepared


def eb_retry_keys():
    return frozenset({'build_retries', 'test_retries'})


def new_job_id() -> str:
    return 'job-' + secrets.token_hex(16)


def result_template(*, backend, synthetic, status, code=None, ok=False,
                    outcome=None, exit_code=None, started=False, job_id=None,
                    resource_ids=(), remaining=(), cleanup='NOT_APPLICABLE',
                    duplicate=False, reconciled=False, execution_code=None,
                    **extra):
    """Build the finite, JSON-safe executor result shape."""
    result = {
        'schema_version': RESULT_SCHEMA_VERSION,
        'backend': backend,
        'synthetic': bool(synthetic),
        'ok': bool(ok),
        'status': status,
        'code': code,
        'outcome': outcome if outcome is not None else status,
        'exit_code': exit_code,
        'started': bool(started),
        'job_id': job_id,
        'resource_ids': list(resource_ids),
        'remaining_resource_ids': list(remaining),
        'cleanup': cleanup,
        'duplicate': bool(duplicate),
        'reconciled': bool(reconciled),
    }
    if synthetic:
        result['enforcement'] = SYNTHETIC_ENFORCEMENT
        result['executed_real'] = False
        result['simulated'] = True
    else:
        result['enforcement'] = NOT_VERIFIED_ENFORCEMENT
        result['executed_real'] = False
        result['simulated'] = False
    result.update(extra)
    return result


class SyntheticExecutor(Executor):
    """Explicit offline simulation; performs no execution and no enforcement."""

    backend = 'synthetic'
    synthetic = True
    owner_token = 'synthetic-simulation-not-a-real-owner'

    def __init__(self, *, outcome='COMPLETED', exit_code=None, probe_code=None):
        if outcome not in SYNTHETIC_OUTCOMES:
            raise ExecutorError(INVALID_REQUEST, 'unsupported synthetic outcome')
        if probe_code is not None and (
                not isinstance(probe_code, str)
                or _REASON_RE.fullmatch(probe_code) is None):
            raise ExecutorError(INVALID_REQUEST, 'invalid synthetic probe code')
        if exit_code is not None and (type(exit_code) is not int or exit_code < 0):
            raise ExecutorError(INVALID_REQUEST, 'invalid synthetic exit code')
        self._outcome = outcome
        self._exit_code = exit_code
        self._probe_code = probe_code
        self._records = {}

    def _result(self, status, **kwargs):
        return result_template(backend=self.backend, synthetic=True, status=status,
                               **kwargs)

    def probe(self):
        if self._probe_code is not None:
            return self._result('BLOCKED', code=self._probe_code,
                                cleanup='NOT_APPLICABLE',
                                capabilities={'verified': False,
                                              'synthetic': True})
        return self._result('READY', ok=True, cleanup='NOT_APPLICABLE',
                            capabilities={
                                'verified': False,
                                'synthetic': True,
                                'enforcement': SYNTHETIC_ENFORCEMENT,
                            })

    def prepare(self, plan, *, snapshot_dir, limits):
        frozen = self.require_plan(plan)
        resolved = self.require_limits(limits)
        if not isinstance(snapshot_dir, (str, os.PathLike)):
            raise ExecutorError('INVALID_SNAPSHOT', 'snapshot directory is invalid')
        job_id = new_job_id()
        prepared = PreparedJob(
            backend=self.backend, synthetic=True, job_id=job_id,
            plan_id=frozen.plan_id, image_digest=frozen.image_digest,
            snapshot_dir=str(snapshot_dir), limits=resolved,
            owner_token=self.owner_token, container_name='',
            create_argv=(), fixed_command=())
        self._records[job_id] = {
            'prepared': prepared, 'status': 'PREPARED', 'cleanup': 'CLEAN',
            'remaining': [], 'resources': [], 'canceled': False,
        }
        return prepared

    def run(self, prepared, *, timeout_seconds=None):
        job = self.require_prepared(prepared)
        if timeout_seconds is None:
            timeout_seconds = min(job.limits.step_timeout_seconds,
                                  job.limits.max_duration_seconds)
        timeout = self.require_timeout(timeout_seconds)
        record = self._records.get(job.job_id)
        if record is None:
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job is not registered')
        if record['status'] != 'PREPARED':
            raise ExecutorError(INVALID_PREPARED_JOB, 'prepared job was already run')
        outcome = self._outcome
        common = dict(job_id=job.job_id, started=False, timeout_seconds=timeout)
        if outcome == 'COMPLETED':
            exit_code = 0 if self._exit_code is None else self._exit_code
            if exit_code == 0:
                status, code, ok = 'COMPLETED', None, True
            else:
                status, code, ok = 'EXECUTION_FAILED', 'NONZERO_EXIT', False
            result = self._result(status, code=code, ok=ok, outcome=status,
                                  exit_code=exit_code, cleanup='CLEAN', **common)
        elif outcome == 'EXECUTION_FAILED':
            result = self._result('EXECUTION_FAILED', code='NONZERO_EXIT', ok=False,
                                  exit_code=1 if self._exit_code is None else self._exit_code,
                                  cleanup='CLEAN', **common)
        elif outcome == 'CLEANUP_PENDING':
            result = self._result('CLEANUP_PENDING', code='CLEANUP_FAILED', ok=False,
                                  outcome='COMPLETED', exit_code=0,
                                  cleanup='CLEANUP_PENDING', **common)
            resource = 'synthetic-owned-' + job.job_id
            result['resource_ids'] = [resource]
            result['remaining_resource_ids'] = [resource]
        elif outcome == 'CREATE_FAILED':
            result = self._result('CREATE_FAILED', code='CREATE_FAILED', ok=False,
                                  outcome='CREATE_FAILED', **common)
        elif outcome == 'START_FAILED':
            result = self._result('START_FAILED', code='START_FAILED', ok=False,
                                  cleanup='CLEAN', **common)
        elif outcome == 'TIMEOUT':
            result = self._result('TIMEOUT', code='TIMEOUT', ok=False,
                                  cleanup='CLEAN', **common)
        elif outcome == 'CANCELED':
            result = self._result('CANCELED', code='CANCELED', ok=True,
                                  cleanup='CLEAN', **common)
        else:  # BLOCKED simulation
            result = self._result('BLOCKED', code='ISOLATION_UNVERIFIED', ok=False,
                                  cleanup='CLEAN', **common)
        record['status'] = result['status']
        record['cleanup'] = result['cleanup']
        record['remaining'] = list(result['remaining_resource_ids'])
        record['resources'] = list(result['resource_ids'])
        if result['status'] == 'CANCELED':
            record['canceled'] = True
        return result

    def cancel(self, job_id):
        job_id = self.require_job_id(job_id)
        record = self._records.get(job_id)
        if record is None:
            return self._result('NOT_FOUND', code=UNKNOWN_JOB, ok=False, job_id=job_id)
        if record['canceled']:
            return self._result('CANCELED', code='ALREADY_CANCELED', ok=True,
                                job_id=job_id, cleanup=record['cleanup'],
                                duplicate=True,
                                remaining=record['remaining'])
        if record['status'] not in ('PREPARED',):
            return self._result(record['status'], code='ALREADY_FINISHED', ok=False,
                                job_id=job_id, cleanup=record['cleanup'],
                                remaining=record['remaining'])
        record['canceled'] = True
        record['status'] = 'CANCELED'
        record['cleanup'] = 'CLEAN'
        return self._result('CANCELED', code='CANCELED', ok=True,
                            job_id=job_id, cleanup='CLEAN')

    def reconcile(self, job_id):
        job_id = self.require_job_id(job_id)
        record = self._records.get(job_id)
        if record is None:
            return self._result('NOT_FOUND', code=UNKNOWN_JOB, ok=False, job_id=job_id)
        if record['remaining']:
            return self._result(
                'CLEANUP_PENDING', code='CLEANUP_FAILED', ok=False,
                job_id=job_id, cleanup='CLEANUP_PENDING',
                resource_ids=list(record['resources']),
                remaining=list(record['remaining']), reconciled=True)
        return self._result(record['status'], code=None, ok=record['status'] == 'COMPLETED',
                            job_id=job_id, cleanup='CLEAN',
                            remaining=[], reconciled=True)

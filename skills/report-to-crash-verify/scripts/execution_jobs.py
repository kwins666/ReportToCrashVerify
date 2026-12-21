"""Approved project jobs shared by multiple Findings within one run (v0.3 Task 6).

This is a trusted, controller-side library.  It is intentionally **not**
wired to an ``rtc`` CLI command: no approval server, authenticated Unix
socket controller, or persisted recovery journal exists in Task 6.  The
offline suite drives it with the real in-memory ``ApprovalAuthority``, a fake
clock and in-process fake executors; real Docker and real CMake/CTest are
NOT_RUN.

A project job is keyed by ``run_id`` + the immutable Task-1 plan digest + the
Task-4 image/build/test cache keys derived by ``tools.controller.images``.
Within one run two Findings requesting the same approved recipe, source
snapshot, build configuration and profile attach to the same project job:
the build runs once and the selected approved test runs once.  Each Finding
gets its own independent association record; no Finding verdict, dynamic
verdict or report conclusion is produced, stored or shared here.  A changed
source snapshot, build/test configuration, recipe, image or profile derives a
different job identity.  The job registry is in-memory and per-run; only the
trusted image store from :mod:`tools.controller.images` is a cross-run
concept, so a different run can never hit this run's job result.

Execution uses the existing trusted layers directly: Task-1 plan resolution,
Task-2 ``ApprovalAuthority.authorize`` (single-use grant -> lease, then
same-lease action/retry rechecks), Task-3 ``BudgetLedger`` attempt reservation
and finite limits, Task-4 cache identities, and the Task-5 executor contract
``probe / prepare / run / cancel / reconcile``.  Build and test are separate
attempts under one active lease and ledger.  A failed build is terminal for
that job and never starts a test.  Only recoverable infrastructure failures
(``CREATE_FAILED`` / ``START_FAILED`` / ``WAIT_FAILED`` with clean cleanup and
remaining Task-3 retry allowance) are retried; assertion failures, timeouts,
cancellations and policy blocks are terminal.

Raw executor/authority diagnostics are never echoed.  ``ok`` describes the
represented lifecycle only.  Fake or synthetic executor results are
``simulated: True`` and ``executed``/``executed_real`` remain false.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import stat
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import execution_budget as _budget
import execution_journal as _journal
import execution_plan as _plan
import execution_policy as _policy
import policy as _legacy_policy
import source_snapshot as _snapshot
import state as _state
from tools.controller import images as _images
from tools.controller import recipes as _recipes
from tools.controller import workspace as _workspace
from tools.controller.docker_backend import DockerExecutor
from tools.controller.executor import (
    ExecutorError, ExecutionPlan, PreparedJob, SYNTHETIC_ENFORCEMENT,
    NOT_VERIFIED_ENFORCEMENT,
)

JOBS_SCHEMA_VERSION = 1
JOB_CONTROLLER_NAME = 'rtc-recipe-jobs-library'
_DOCKER_ENFORCEMENT = 'DOCKER_DAEMON_AND_CONTAINER_CONFIG'
_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]{0,127}\Z')
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_FINDINGS_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_LEASE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_FINDING_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_RESOURCE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
_CLEANUP_STATES = frozenset({'CLEAN', 'CLEANUP_PENDING', 'NOT_APPLICABLE'})
_TERMINAL_STATUSES = frozenset({
    'COMPLETED', 'BUILD_FAILED', 'EXECUTION_FAILED', 'TIMEOUT', 'CANCELLED',
    'BLOCKED', 'NO_TEST_AVAILABLE', 'CLEANUP_PENDING', 'NEED_AUTHORIZATION',
})
_ALLOWED_CONTEXT_KEYS = frozenset({'build_config'})
_WORKSPACE_CLEANUP_STATES = frozenset({'CLEAN', 'CLEANUP_PENDING'})
_ACTION_BUILD = 'build'
_ACTION_TEST = 'test'
_REGISTRY_LOCKS_GUARD = threading.Lock()
_REGISTRY_LOCKS = {}


def _job_registry_lock(job_id):
    """Per-job reentrant lock shared by every in-process manager instance."""
    with _REGISTRY_LOCKS_GUARD:
        lock = _REGISTRY_LOCKS.get(job_id)
        if lock is None:
            lock = threading.RLock()
            _REGISTRY_LOCKS[job_id] = lock
        return lock


class JobsError(ValueError):
    """Stable jobs configuration/lifecycle error (fixed short message)."""

    def __init__(self, code: str, message: str):
        if (_CODE_RE.fullmatch(code) is None or not isinstance(message, str)
                or not message or len(message) > 200
                or '\n' in message or '\r' in message):
            raise ValueError('invalid JobsError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _safe_code(value, default):
    if isinstance(value, str) and _CODE_RE.fullmatch(value) is not None:
        return value
    return default


def _strict_positive_int(value):
    return type(value) is int and value > 0


def _canonical_bytes(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')


def _json_safe_copy(value):
    try:
        return copy.deepcopy(value)
    except Exception:
        return None


def _path_arg(value, label):
    if not isinstance(value, (str, os.PathLike)):
        raise JobsError('INVALID_CONFIGURATION', label + ' path is invalid')
    try:
        raw = os.fspath(value)
        if not isinstance(raw, str) or not raw or '\x00' in raw:
            raise ValueError
        return Path(raw)
    except (TypeError, ValueError, OSError):
        raise JobsError('INVALID_CONFIGURATION', label + ' path is invalid') from None


@dataclass(frozen=True)
class FindingAssociation:
    """One Finding's independent link to a shared project job result.

    These records deliberately contain no verdict/dynamic-verdict field: a
    passing project test is engineering evidence for a Finding's reviewer,
    never an automatic Finding conclusion.
    """

    schema_version: int
    association_id: str
    finding_id: str
    job_id: str
    run_id: str
    project_id: str
    plan_id: str
    recipe_id: str
    build_key: str
    test_key: str
    status: str
    code: str | None
    exit_code: int | None
    build_status: str | None
    test_status: str | None
    synthetic: bool
    simulated: bool
    executed_real: bool

    def as_dict(self):
        return {
            'schema_version': self.schema_version,
            'association_id': self.association_id,
            'finding_id': self.finding_id,
            'job_id': self.job_id,
            'run_id': self.run_id,
            'project_id': self.project_id,
            'plan_id': self.plan_id,
            'recipe_id': self.recipe_id,
            'build_key': self.build_key,
            'test_key': self.test_key,
            'status': self.status,
            'code': self.code,
            'exit_code': self.exit_code,
            'build_status': self.build_status,
            'test_status': self.test_status,
            'synthetic': self.synthetic,
            'simulated': self.simulated,
            'executed_real': self.executed_real,
        }

    to_dict = as_dict


@dataclass(frozen=True)
class Job:
    """Immutable structured snapshot of one project job or denial."""

    schema_version: int
    controller: str
    job_id: str | None
    run_id: str | None
    project_id: str | None
    plan_id: str | None
    recipe_id: str | None
    status: str
    code: str | None
    ok: bool
    executed: bool
    executed_real: bool
    simulated: bool
    synthetic: bool
    backend: str | None
    build_key: str | None
    test_key: str | None
    build: dict | None
    test: dict | None
    attempts: dict | None
    budget: dict | None
    lease_id: str | None
    finding_ids: tuple
    associations: tuple
    gaps: tuple
    recipe_version: int | None = None
    recipe_commands_digest: str | None = None
    workspace_cleanup: str | None = None

    def as_dict(self):
        return {
            'schema_version': self.schema_version,
            'controller': self.controller,
            'job_id': self.job_id,
            'run_id': self.run_id,
            'project_id': self.project_id,
            'plan_id': self.plan_id,
            'recipe_id': self.recipe_id,
            'recipe_version': self.recipe_version,
            'recipe_commands_digest': self.recipe_commands_digest,
            'workspace_cleanup': self.workspace_cleanup,
            'status': self.status,
            'code': self.code,
            'ok': self.ok,
            'executed': self.executed,
            'executed_real': self.executed_real,
            'simulated': self.simulated,
            'synthetic': self.synthetic,
            'backend': self.backend,
            'build_key': self.build_key,
            'test_key': self.test_key,
            'build': _plain(self.build),
            'test': _plain(self.test),
            'attempts': _plain(self.attempts),
            'budget': _plain(self.budget),
            'lease_id': self.lease_id,
            'finding_ids': list(self.finding_ids),
            'associations': [item.as_dict() for item in self.associations],
            'gaps': _plain(list(self.gaps)),
        }

    to_dict = as_dict

    def __getitem__(self, key):
        return getattr(self, key)


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return copy.deepcopy(value)


class _JobRecord:
    """Mutable controller-side state; exposed only through frozen snapshots."""

    def __init__(self, *, job_id, run_id, project_id, plan_id, recipe_id,
                 build_key, test_key, lease_id, finding_ids):
        self.job_id = job_id
        self.run_id = run_id
        self.project_id = project_id
        self.plan_id = plan_id
        self.recipe_id = recipe_id
        self.build_key = build_key
        self.test_key = test_key
        self.lease_id = lease_id
        self.finding_ids = set(finding_ids)
        self.status = 'PLANNED'
        self.code = None
        self.ok = False
        self.executed = False
        self.executed_real = False
        self.simulated = False
        self.synthetic = False
        self.backend = None
        self.build = None
        self.test = None
        self.attempts = None
        self.budget = None
        self.gaps = []
        self.cancel_requested = False
        self.current_executor = None
        self.current_prepared_id = None
        self.current_phase = None
        self.current_attempt_number = None
        self.current_attempt_total = None
        self.ledger = None
        self.terminal = False
        self.recipe_version = None
        self.recipe_commands_digest = None
        self.workspace_cleanup = None
        self.workspace = None
        self.attempt_id = None
        self.attempt_owner_token = None
        self.project_slot_token = None
        self.project_slot_generation = None
        self.pending_cleanups = {}
        self.pending_terminal = None

    def add_findings(self, finding_ids):
        self.finding_ids.update(finding_ids)


class ExecutionJobs:
    """Trusted per-run project-job orchestrator (offline library, no CLI)."""

    def __init__(self, *, run_dir, workspace_root, authority, executor=None,
                 build_executor=None, test_executor=None, runner=None,
                 docker_runner=None, command_runner=None, owner_token=None,
                 catalog=None, approved_tests=None, recipes_registry=None,
                 image_catalog=None, admin_max=None, host_capacity=None,
                 user_hard_caps=None, user_seconds=None, budget_config=None,
                 snapshot_root=None, clock=None, workspace_capacity=None):
        for name in ('authorize', 'get_lease', 'cancel_lease', 'finish_lease'):
            if not callable(getattr(authority, name, None)):
                raise JobsError('INVALID_CONFIGURATION',
                                'approval authority interface is incomplete')
        self._authority = authority
        self._run_dir = _path_arg(run_dir, 'run')
        self._workspace_root = _path_arg(workspace_root, 'workspace')
        supplied_runners = [
            item for item in (runner, docker_runner, command_runner)
            if item is not None]
        if supplied_runners and any(item is not supplied_runners[0]
                                    for item in supplied_runners):
            raise JobsError('INVALID_CONFIGURATION',
                            'only one trusted docker runner may be supplied')
        docker_runner_value = supplied_runners[0] if supplied_runners else None
        if build_executor is None:
            build_executor = executor
        if test_executor is None:
            test_executor = executor
        if build_executor is None or test_executor is None:
            # Default/construct the real recipe-aware Docker executor.  Tests
            # inject an in-process fake runner only through this trusted
            # construction path; no fake executor is the default and no
            # Docker command runs until an approved job is actually submitted.
            docker_options = {}
            if docker_runner_value is not None:
                docker_options['runner'] = docker_runner_value
            if owner_token is not None:
                docker_options['owner_token'] = owner_token
            elif callable(getattr(self._authority, 'controller_owner_token', None)):
                docker_options['owner_token'] = self._authority.controller_owner_token()
            else:
                # In-memory/test authorities cannot persist the token; a
                # manager with a fresh random token must not claim recovery.
                docker_options['owner_token'] = 'owner-' + secrets.token_hex(16)
            if workspace_capacity is not None:
                docker_options['workspace_capacity'] = workspace_capacity
            try:
                docker_executor = DockerExecutor(**docker_options)
            except ExecutorError as exc:
                raise JobsError('INVALID_CONFIGURATION',
                                'trusted Docker executor configuration is invalid') from None
            if build_executor is None:
                build_executor = docker_executor
            if test_executor is None:
                test_executor = docker_executor
        for label, candidate in (('build', build_executor),
                                 ('test', test_executor)):
            if candidate is None or any(
                    not callable(getattr(candidate, name, None))
                    for name in ('probe', 'prepare', 'run', 'cancel',
                                 'reconcile')):
                raise JobsError('INVALID_CONFIGURATION',
                                label + ' executor interface is incomplete')
        self._build_executor = build_executor
        self._test_executor = test_executor
        self._install_attempt_callbacks()
        try:
            registry = _recipes._validated_registry(recipes_registry)
        except _recipes.RecipeError as exc:
            raise JobsError('INVALID_CONFIGURATION', exc.message) from None
        self._recipes = registry
        if catalog is not None and not isinstance(catalog, Mapping):
            raise JobsError('INVALID_CONFIGURATION',
                            'approved test catalog must be a mapping')
        try:
            self._catalog = copy.deepcopy(dict(catalog)) if catalog is not None else None
        except Exception:
            raise JobsError('INVALID_CONFIGURATION',
                            'approved test catalog cannot be copied') from None
        self._approved_tests = None
        if approved_tests is not None:
            if not isinstance(approved_tests, Mapping):
                raise JobsError('INVALID_CONFIGURATION',
                                'approved_tests must be a mapping')
            try:
                self._approved_tests = copy.deepcopy(dict(approved_tests))
            except Exception:
                raise JobsError('INVALID_CONFIGURATION',
                                'approved_tests cannot be copied') from None
        try:
            if image_catalog is None:
                self._image_catalog = _images.load_catalog()
            else:
                self._image_catalog = _images.validate_catalog(
                    copy.deepcopy(image_catalog))
        except Exception:
            raise JobsError('INVALID_CONFIGURATION',
                            'trusted image catalog is unavailable') from None
        if not callable(clock):
            raise JobsError('INVALID_CONFIGURATION',
                            'a trusted callable clock is required')
        self._clock = clock
        for candidate in (self._build_executor, self._test_executor):
            if isinstance(candidate, DockerExecutor):
                candidate.set_clock(clock)
        try:
            self._admin_max = copy.deepcopy(admin_max)
            self._host_capacity = copy.deepcopy(host_capacity)
            self._user_hard_caps = copy.deepcopy(user_hard_caps)
            self._budget_config = copy.deepcopy(budget_config)
        except Exception:
            raise JobsError('INVALID_CONFIGURATION',
                            'budget configuration cannot be copied') from None
        self._user_seconds = user_seconds
        if snapshot_root is None:
            self._snapshot_root = self._run_dir / 'execution' / 'snapshots'
        else:
            self._snapshot_root = _path_arg(snapshot_root, 'snapshot')
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._jobs = {}
        self._attempt_jobs = {}
        self._jobs_dir = self._run_dir / 'execution' / 'jobs'
        self._workspaces_root = self._jobs_dir / 'workspaces'
        self._load_persisted_jobs()

    # ------------------------------------------------------------------
    # Read-only public helpers
    # ------------------------------------------------------------------
    @property
    def jobs(self):
        # Registry tampering is never swallowed for listings: any unsafe,
        # malformed or missing persisted state raises JobsError.
        self._refresh_all_from_disk()
        with self._condition:
            return tuple(self._snapshot(record)
                         for record in sorted(
                             self._jobs.values(), key=lambda item: item.job_id))

    def get(self, job_id):
        if not isinstance(job_id, str):
            return None
        if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is not None:
            self._load_job_from_disk(job_id)
        with self._condition:
            record = self._jobs.get(job_id)
            return None if record is None else self._snapshot(record)

    def job_id_for(self, plan_id, *, context=None):
        """Return the deterministic job id for a valid approved request.

        Returns ``None`` when the plan, recipe, catalog or cache identity is
        unavailable; performs no authorization, budget, executor or file
        mutation.
        """
        try:
            frozen, plan_dict = self._resolve_plan(plan_id)
            catalog_for_recipe = self._catalog
            if catalog_for_recipe is None and self._approved_tests is not None:
                catalog_for_recipe = self._approved_tests
            recipe = _recipes.resolve_for_plan(
                plan_dict, catalog=catalog_for_recipe, recipes=self._recipes)
            normalized = self._normalize_context(recipe, context)
            job_id, _identity = self._derive_identity(
                frozen, plan_dict, normalized, recipe)
            return job_id
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Identity / configuration helpers
    # ------------------------------------------------------------------
    def _resolve_plan(self, plan_id):
        if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
            raise JobsError('INVALID_REQUEST', 'plan identifier is invalid')
        try:
            path = _plan.plan_path(self._run_dir, plan_id)
            stored = _plan.load_plan(path)
            computed = _plan.plan_id(stored)
            if computed != plan_id:
                raise JobsError('PLAN_INVALID', 'stored plan digest does not match')
            frozen = ExecutionPlan.from_plan(stored)
        except JobsError:
            raise
        except Exception as exc:
            code = getattr(exc, 'code', None)
            if code == 'MISSING_MATERIAL':
                raise JobsError('PLAN_NOT_FOUND', 'stored plan was not found') from None
            raise JobsError('PLAN_INVALID', 'stored plan is invalid') from None
        if frozen.plan_id != plan_id:
            raise JobsError('PLAN_INVALID', 'stored plan digest does not match')
        return frozen, frozen.as_plan()

    def _normalize_context(self, recipe, context):
        """Return trusted recipe defaults; deny arbitrary caller overrides.

        Environment/network, collectors, detectors and build configuration
        come only from the controller-owned recipe whose fixed argv actually
        executes.  A caller may omit context, pass an empty mapping or repeat
        the exact recipe default build_config; everything else (including
        unknown keys and any different value) is denied before any approval
        or execution side effect.
        """
        normalized = recipe.cache_context()
        if context is None:
            return normalized
        if not isinstance(context, Mapping):
            raise JobsError('INVALID_CACHE_CONTEXT',
                            'job cache context must be a mapping')
        try:
            keys = set(context)
        except Exception:
            raise JobsError('INVALID_CACHE_CONTEXT',
                            'job cache context keys are invalid') from None
        if not keys:
            return normalized
        if any(not isinstance(key, str) for key in keys) or keys - _ALLOWED_CONTEXT_KEYS:
            raise JobsError('INVALID_CACHE_CONTEXT',
                            'job cache context contains a disallowed override')
        try:
            _canonical_bytes(context.get('build_config'))
        except Exception:
            raise JobsError('INVALID_CACHE_CONTEXT',
                            'job cache context is not JSON-safe data') from None
        if context.get('build_config') != normalized['build_config']:
            raise JobsError('INVALID_CACHE_CONTEXT',
                            'cache context override does not match the fixed recipe execution')
        return normalized

    def _derive_identity(self, frozen, plan_dict, normalized_context, recipe):
        try:
            resolved = _images.resolve_recipe(
                self._image_catalog, recipe_id=plan_dict['recipe_id'],
                platform=plan_dict['platform'])
        except Exception:
            raise JobsError('IMAGE_RECIPE_UNAVAILABLE',
                            'approved image recipe is unavailable') from None
        try:
            recipe_commands_digest = recipe.commands_digest()
            project_recipe_identity = {
                'recipe_id': recipe.recipe_id,
                'version': recipe.version,
                'commands_digest': recipe_commands_digest,
            }
            keys = _images.derive_keys(
                base_digest=resolved['base_digest'],
                platform=resolved['platform'],
                toolchain=resolved['toolchain'],
                lock_digest=resolved['lock_digest'],
                recipe_id=resolved['recipe_id'],
                recipe_version=resolved['recipe_version'],
                dependencies=resolved['dependencies'],
                project_id=plan_dict['project_id'],
                source_sha256=plan_dict['source_sha256'],
                build_config=normalized_context['build_config'],
                test_ids=plan_dict['test_ids'],
                profiles=plan_dict['profiles'],
                detectors=normalized_context['detectors'],
                environment=normalized_context['environment'],
                collectors=normalized_context['collectors'],
                project_recipe_identity=project_recipe_identity)
        except Exception:
            raise JobsError('CACHE_KEY_UNAVAILABLE',
                            'build/test cache identity is unavailable') from None
        if not keys.build_available or not keys.test_available:
            raise JobsError('CACHE_KEY_UNAVAILABLE',
                            'build/test cache identity is incomplete')
        material = {
            'schema_version': JOBS_SCHEMA_VERSION,
            'kind': 'rtc-project-job',
            'run_id': plan_dict['run_id'],
            'project_id': plan_dict['project_id'],
            'plan_id': frozen.plan_id,
            'recipe_id': plan_dict['recipe_id'],
            'recipe_version': recipe.version,
            'recipe_commands_digest': recipe_commands_digest,
            'image_key': resolved['image_key'],
            'build_key': keys.build_key,
            'test_key': keys.test_key,
        }
        digest = hashlib.sha256(_canonical_bytes(material)).hexdigest()
        job_id = 'job-' + digest[:32]
        return job_id, {
            'image_key': resolved['image_key'],
            'build_key': keys.build_key,
            'test_key': keys.test_key,
            'recipe_version': recipe.version,
            'recipe_commands_digest': recipe_commands_digest,
        }

    def _read_clock(self):
        if not callable(self._clock):
            return None
        try:
            reading = self._clock()
        except Exception:
            return None
        if type(reading) is not int or reading < 0 or reading > 2 ** 63 - 1:
            return None
        return reading

    def _finish_time(self, ledger):
        return self._finish_reading(ledger)[0]

    def _finish_reading(self, ledger):
        """Return (time, sampled); unsampled high-water is cleanup-only."""
        reading = self._read_clock()
        if reading is not None:
            return reading, True
        if ledger is not None:
            try:
                snapshot = ledger.snapshot()
                high_water = snapshot.get('last_trusted_at')
                if type(high_water) is int and high_water >= 0:
                    return high_water, False
            except Exception:
                pass
        return None, False

    def _effective_now(self, ledger, reading):
        """Record this reading and return (high-water time, remaining seconds)."""
        snapshot = ledger.snapshot()
        remaining = 0
        if snapshot.get('status') == _budget.LEDGER_ACTIVE:
            remaining = ledger.remaining(reading)
            snapshot = ledger.snapshot()
        high_water = snapshot.get('last_trusted_at')
        if type(high_water) is int and high_water >= 0:
            return max(reading, high_water), remaining
        return reading, remaining

    def _normalize_findings(self, finding_ids):
        if (isinstance(finding_ids, (str, bytes, bytearray))
                or not isinstance(finding_ids, (list, tuple, set, frozenset))):
            return None
        result = []
        for item in finding_ids:
            if (not isinstance(item, str)
                    or _FINDING_ID_RE.fullmatch(item) is None):
                return None
            if item not in result:
                result.append(item)
        if not result:
            return None
        return tuple(sorted(result))

    def _validate_findings_exist(self, frozen, finding_ids):
        """Validate finding IDs against the current persisted run state."""
        if frozen.run_id != self._run_dir.name:
            return 'RUN_STATE_MISMATCH'
        path = self._run_dir / 'state.json'
        try:
            info = os.lstat(path)
        except OSError:
            return 'RUN_STATE_UNAVAILABLE'
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return 'RUN_STATE_UNAVAILABLE'
        if info.st_size > 64 * 1024 * 1024:
            return 'RUN_STATE_UNAVAILABLE'
        try:
            value = _state.load_state(path)
        except Exception:
            return 'RUN_STATE_UNAVAILABLE'
        if not isinstance(value, Mapping) or value.get('run_id') != frozen.run_id:
            return 'RUN_STATE_MISMATCH'
        findings = value.get('findings')
        if not isinstance(findings, Mapping):
            return 'RUN_STATE_UNAVAILABLE'
        for finding_id in finding_ids:
            if finding_id not in findings:
                return 'UNKNOWN_FINDING'
        return None

    # ------------------------------------------------------------------
    # Run-scoped persistent job registry (execution/jobs)
    # ------------------------------------------------------------------
    def _ensure_jobs_dir(self):
        try:
            _workspace._ensure_private_dir(
                self._run_dir / 'execution', 'execution')
            _workspace._ensure_private_dir(self._jobs_dir, 'job registry')
        except _workspace.WorkspaceError as exc:
            raise JobsError('JOBS_REGISTRY_UNSAFE',
                            'job registry directory is unavailable or unsafe') from None

    def _validate_registry_chain(self):
        try:
            _workspace._lstat_private_dir(
                self._run_dir / 'execution', 'execution')
            if os.path.lexists(self._jobs_dir):
                _workspace._lstat_private_dir(self._jobs_dir, 'job registry')
        except _workspace.WorkspaceError:
            raise JobsError('JOBS_REGISTRY_UNSAFE',
                            'job registry directory is unavailable or unsafe') from None

    def _read_job_record_from_disk(self, job_id):
        if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
            return None
        if not os.path.lexists(self._run_dir / 'execution'):
            return None
        self._validate_registry_chain()
        if not os.path.lexists(self._jobs_dir):
            return None
        path = self._jobs_dir / (job_id + '.json')
        if not os.path.lexists(path):
            return None
        try:
            doc = _workspace._read_private_json(
                path, 'job registry entry', code='JOBS_REGISTRY_UNSAFE')
        except _workspace.WorkspaceError:
            raise JobsError('JOBS_REGISTRY_UNSAFE',
                            'job registry entry is unavailable or unsafe') from None
        record = self._record_from_persisted(job_id, doc)
        if record is None:
            raise JobsError('JOBS_REGISTRY_INVALID',
                            'job registry entry is invalid')
        return record

    @staticmethod
    def _merge_persisted_into(target, fresh):
        """Merge a freshly loaded persisted snapshot into a live record.

        Associations are unioned and never dropped; runtime-only state on the
        live record (workspace handle, pending owned-container reconciliation)
        is preserved so stale managers cannot lose peers' attachments or the
        ability to finish safe cleanup.
        """
        target.finding_ids.update(fresh.finding_ids)
        for attr in ('status', 'code', 'ok', 'executed', 'executed_real',
                     'simulated', 'synthetic', 'backend', 'build', 'test',
                     'attempts', 'budget', 'gaps', 'lease_id',
                     'recipe_version', 'recipe_commands_digest',
                     'workspace_cleanup'):
            try:
                value = getattr(fresh, attr)
            except AttributeError:
                continue
            setattr(target, attr, copy.deepcopy(value))
        target.terminal = True

    def _load_job_from_disk(self, job_id):
        if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
            return None
        with _job_registry_lock(job_id):
            fresh = self._read_job_record_from_disk(job_id)
            if fresh is None:
                return None
            with self._condition:
                existing = self._jobs.get(job_id)
                if existing is None:
                    self._jobs[job_id] = fresh
                    return fresh
                if existing.terminal:
                    self._merge_persisted_into(existing, fresh)
                else:
                    # Never overwrite an active in-process record with a
                    # persisted snapshot; keep both sets of associations.
                    existing.finding_ids.update(fresh.finding_ids)
                return existing

    def _load_persisted_jobs(self):
        if not os.path.lexists(self._jobs_dir):
            # Even an earlier execution-directory symlink is unsafe once a
            # registry is expected to live there.
            if os.path.lexists(self._run_dir / 'execution'):
                try:
                    _workspace._lstat_private_dir(
                        self._run_dir / 'execution', 'execution')
                except _workspace.WorkspaceError:
                    raise JobsError(
                        'JOBS_REGISTRY_UNSAFE',
                        'job registry directory is unavailable or unsafe') from None
            return
        self._validate_registry_chain()
        try:
            names = sorted(os.listdir(self._jobs_dir))
        except OSError:
            raise JobsError('JOBS_REGISTRY_UNSAFE',
                            'job registry directory is unavailable or unsafe') from None
        for name in names:
            if not name.endswith('.json') or name.endswith('.runtime.json'):
                continue
            job_id = name[:-5]
            if (re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None):
                raise JobsError('JOBS_REGISTRY_UNSAFE',
                                'job registry entry name is invalid')
            self._load_job_from_disk(job_id)

    def _refresh_all_from_disk(self):
        if not os.path.lexists(self._jobs_dir):
            if os.path.lexists(self._run_dir / 'execution'):
                self._validate_registry_chain()
            return
        self._validate_registry_chain()
        try:
            names = sorted(os.listdir(self._jobs_dir))
        except OSError:
            raise JobsError('JOBS_REGISTRY_UNSAFE',
                            'job registry directory is unavailable or unsafe') from None
        for name in names:
            if not name.endswith('.json') or name.endswith('.runtime.json'):
                continue
            job_id = name[:-5]
            if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
                raise JobsError('JOBS_REGISTRY_UNSAFE',
                                'job registry entry name is invalid')
            with _job_registry_lock(job_id):
                fresh = self._read_job_record_from_disk(job_id)
                if fresh is None:
                    continue
                with self._condition:
                    existing = self._jobs.get(job_id)
                    if existing is None:
                        self._jobs[job_id] = fresh
                    elif existing.terminal:
                        self._merge_persisted_into(existing, fresh)
                    else:
                        existing.finding_ids.update(fresh.finding_ids)

    def _record_from_persisted(self, job_id, doc):
        try:
            if (not isinstance(doc, Mapping)
                    or set(doc) != {
                        'schema_version', 'kind', 'terminal', 'job',
                        'finding_ids', 'recipe_version',
                        'recipe_commands_digest', 'workspace_cleanup'}
                    or doc.get('schema_version') != JOBS_SCHEMA_VERSION
                    or doc.get('kind') != 'rtc-project-job-state'
                    or doc.get('terminal') is not True):
                return None
            job = doc.get('job')
            if not isinstance(job, Mapping) or job.get('job_id') != job_id:
                return None
            if (job.get('schema_version') != JOBS_SCHEMA_VERSION
                    or job.get('controller') != JOB_CONTROLLER_NAME):
                return None
            run_id = job.get('run_id')
            plan_id = job.get('plan_id')
            status = job.get('status')
            if (not isinstance(run_id, str)
                    or _FINDINGS_RUN_ID_RE.fullmatch(run_id) is None
                    or not isinstance(plan_id, str)
                    or _PLAN_ID_RE.fullmatch(plan_id) is None
                    or status not in _TERMINAL_STATUSES):
                return None
            finding_ids = doc.get('finding_ids')
            if (not isinstance(finding_ids, list)
                    or sorted(set(finding_ids)) != sorted(finding_ids)
                    or job.get('finding_ids') != finding_ids):
                return None
            # A controller-interrupted job may have no durable association if
            # the process died before its terminal state was ever written.
            # No finding is invented for it; every other job still requires
            # at least one association to avoid an anonymous terminal record.
            if not finding_ids and not (
                    status == 'CANCELLED'
                    and job.get('code') == 'CONTROLLER_INTERRUPTED'):
                return None
            if any(not isinstance(item, str)
                   or _FINDING_ID_RE.fullmatch(item) is None
                   for item in finding_ids):
                return None
            for key in ('build_key', 'test_key'):
                value = job.get(key)
                if value is not None and (not isinstance(value, str)
                                          or re.fullmatch(r'sha256:[0-9a-f]{64}', value) is None):
                    return None
            record = _JobRecord(
                job_id=job_id, run_id=run_id,
                project_id=job.get('project_id'),
                plan_id=plan_id, recipe_id=job.get('recipe_id'),
                build_key=job.get('build_key'), test_key=job.get('test_key'),
                lease_id=job.get('lease_id'), finding_ids=finding_ids)
            record.status = status
            record.code = job.get('code')
            record.ok = job.get('ok') is True
            record.executed = job.get('executed') is True
            record.executed_real = job.get('executed_real') is True
            record.simulated = job.get('simulated') is True
            record.synthetic = job.get('synthetic') is True
            record.backend = job.get('backend')
            record.build = copy.deepcopy(job.get('build'))
            record.test = copy.deepcopy(job.get('test'))
            record.attempts = copy.deepcopy(job.get('attempts'))
            record.budget = copy.deepcopy(job.get('budget'))
            record.gaps = list(copy.deepcopy(job.get('gaps') or []))
            record.recipe_version = doc.get('recipe_version')
            record.recipe_commands_digest = doc.get('recipe_commands_digest')
            workspace_cleanup = doc.get('workspace_cleanup')
            if workspace_cleanup is not None and workspace_cleanup not in _WORKSPACE_CLEANUP_STATES:
                return None
            record.workspace_cleanup = workspace_cleanup
            record.terminal = True
            return record
        except Exception:
            return None

    def _persist_record(self, record):
        if not record.terminal or record.job_id is None:
            return
        with _job_registry_lock(record.job_id):
            self._persist_record_locked(record)

    def _persist_record_locked(self, record):
        if not record.terminal or record.job_id is None:
            return
        self._ensure_jobs_dir()
        snapshot = self._snapshot(record)
        payload = {
            'schema_version': JOBS_SCHEMA_VERSION,
            'kind': 'rtc-project-job-state',
            'terminal': True,
            'job': snapshot.as_dict(),
            'finding_ids': sorted(record.finding_ids),
            'recipe_version': record.recipe_version,
            'recipe_commands_digest': record.recipe_commands_digest,
            'workspace_cleanup': record.workspace_cleanup,
        }
        data = _canonical_bytes(payload) + b'\n'
        if len(data) > 8 * 1024 * 1024:
            raise JobsError('JOBS_REGISTRY_UNAVAILABLE',
                            'job state is too large to persist safely')
        target = self._jobs_dir / (record.job_id + '.json')
        if os.path.lexists(target):
            try:
                existing = os.lstat(target)
            except OSError:
                raise JobsError('JOBS_REGISTRY_UNSAFE',
                                'existing job state is unavailable') from None
            if (stat.S_ISLNK(existing.st_mode)
                    or not stat.S_ISREG(existing.st_mode)
                    or existing.st_uid != (os.geteuid() if hasattr(os, 'geteuid') else os.getuid())
                    or stat.S_IMODE(existing.st_mode) != 0o600):
                raise JobsError('JOBS_REGISTRY_UNSAFE',
                                'existing job state is unsafe')
        temp_name = '.' + record.job_id + '.' + secrets.token_hex(8) + '.tmp'
        temp_path = self._jobs_dir / temp_name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(temp_path, flags, 0o600)
        except OSError:
            raise JobsError('JOBS_REGISTRY_UNAVAILABLE',
                            'job state could not be created') from None
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError('short write')
                view = view[written:]
            os.fsync(fd)
        except OSError:
            os.close(fd)
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise JobsError('JOBS_REGISTRY_UNAVAILABLE',
                            'job state could not be written') from None
        os.close(fd)
        try:
            os.replace(temp_path, target)
            try:
                dir_fd = os.open(self._jobs_dir, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except OSError:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise JobsError('JOBS_REGISTRY_UNAVAILABLE',
                            'job state could not be committed') from None

    # ------------------------------------------------------------------
    # Snapshot construction
    # ------------------------------------------------------------------
    def _base_fields(self):
        return {
            'schema_version': JOBS_SCHEMA_VERSION,
            'controller': JOB_CONTROLLER_NAME,
        }

    def _denial(self, status, code, *, plan_id=None, run_id=None,
                project_id=None, recipe_id=None, finding_ids=(),
                build_key=None, test_key=None, gaps=()):
        return Job(
            **self._base_fields(), job_id=None, run_id=run_id,
            project_id=project_id, plan_id=plan_id, recipe_id=recipe_id,
            status=status, code=code, ok=False, executed=False,
            executed_real=False, simulated=True, synthetic=False, backend=None,
            build_key=build_key, test_key=test_key, build=None, test=None,
            attempts=None, budget=None, lease_id=None,
            finding_ids=tuple(finding_ids), associations=(),
            gaps=tuple(copy.deepcopy(list(gaps))))

    def _snapshot(self, record):
        results = [item for item in (record.build, record.test)
                   if isinstance(item, Mapping)]
        if results:
            synthetic = all(
                item.get('synthetic') is True for item in results)
            simulated = all(
                item.get('simulated') is True or item.get('synthetic') is True
                for item in results)
            executed_real = any(item.get('executed_real') is True
                                for item in results)
        else:
            # A recovered interrupted job has no phase result to inspect.
            # Preserve only the bounded provenance proven by its signed
            # attempt instead of inventing build/test output.
            synthetic = record.synthetic is True
            simulated = record.simulated is True
            executed_real = record.executed_real is True
        backend = record.backend
        if backend is None and results:
            backend = results[0].get('backend')
        build_status = (record.build.get('status')
                        if isinstance(record.build, Mapping) else None)
        test_status = (record.test.get('status')
                       if isinstance(record.test, Mapping) else None)
        exit_code = None
        if isinstance(record.test, Mapping) and type(record.test.get('exit_code')) is int:
            exit_code = record.test.get('exit_code')
        associations = []
        for finding_id in sorted(record.finding_ids):
            material = {
                'schema_version': JOBS_SCHEMA_VERSION,
                'kind': 'rtc-finding-job-association',
                'run_id': record.run_id,
                'job_id': record.job_id,
                'finding_id': finding_id,
            }
            digest = hashlib.sha256(_canonical_bytes(material)).hexdigest()
            associations.append(FindingAssociation(
                schema_version=JOBS_SCHEMA_VERSION,
                association_id='assoc-' + digest[:32],
                finding_id=finding_id,
                job_id=record.job_id,
                run_id=record.run_id,
                project_id=record.project_id,
                plan_id=record.plan_id,
                recipe_id=record.recipe_id,
                build_key=record.build_key,
                test_key=record.test_key,
                status=record.status,
                code=record.code,
                exit_code=exit_code,
                build_status=build_status,
                test_status=test_status,
                synthetic=synthetic,
                simulated=simulated,
                executed_real=executed_real,
            ))
        return Job(
            **self._base_fields(), job_id=record.job_id, run_id=record.run_id,
            project_id=record.project_id, plan_id=record.plan_id,
            recipe_id=record.recipe_id, status=record.status,
            code=record.code, ok=bool(record.ok),
            executed=bool(executed_real), executed_real=bool(executed_real),
            simulated=simulated, synthetic=synthetic, backend=backend,
            build_key=record.build_key, test_key=record.test_key,
            build=_plain(record.build), test=_plain(record.test),
            attempts=_plain(record.attempts), budget=_plain(record.budget),
            lease_id=record.lease_id,
            finding_ids=tuple(sorted(record.finding_ids)),
            associations=tuple(associations),
            gaps=tuple(_plain(list(record.gaps))),
            recipe_version=record.recipe_version,
            recipe_commands_digest=record.recipe_commands_digest,
            workspace_cleanup=record.workspace_cleanup)

    # ------------------------------------------------------------------
    # Authorization, budget, executor helpers
    # ------------------------------------------------------------------
    def _authorize(self, plan_dict, action, principal, now, mode, gate_request,
                   lease_id=None):
        """Return ``(lease, None, None)`` or ``(None, status, code)``."""
        try:
            decision = self._authority.authorize(
                plan_dict, action, principal, now, mode=mode,
                gate_request=gate_request, lease_id=lease_id)
        except Exception:
            return None, 'BLOCKED', 'APPROVAL_UNAVAILABLE'
        if not isinstance(decision, Mapping):
            return None, 'BLOCKED', 'APPROVAL_UNAVAILABLE'
        verdict = decision.get('decision')
        reason = _safe_code(decision.get('reason'), 'APPROVAL_DENIED')
        if verdict != _legacy_policy.ALLOW:
            if verdict == _policy.NEED_AUTHORIZATION:
                status = 'NEED_AUTHORIZATION'
            elif verdict == _legacy_policy.NO_TEST_AVAILABLE:
                status = 'NO_TEST_AVAILABLE'
            else:
                status = 'BLOCKED'
            return None, status, reason
        new_lease_id = decision.get('lease_id')
        if (not isinstance(new_lease_id, str)
                or _LEASE_ID_RE.fullmatch(new_lease_id) is None):
            return None, 'BLOCKED', 'LEASE_INVALID'
        try:
            lease = self._authority.get_lease(new_lease_id)
        except Exception:
            return None, 'BLOCKED', 'APPROVAL_UNAVAILABLE'
        plan_digest = _plan.plan_id(plan_dict)
        if (not isinstance(lease, Mapping)
                or lease.get('lease_id') != new_lease_id
                or lease.get('plan_digest') != plan_digest
                or lease.get('status') != _policy.LEASE_ACTIVE):
            return None, 'NEED_AUTHORIZATION', 'LEASE_NOT_ACTIVE'
        return lease, None, None

    def _cancel_lease(self, lease_id):
        if not isinstance(lease_id, str):
            return False
        try:
            return self._authority.cancel_lease(lease_id) is True
        except Exception:
            return False

    @staticmethod
    def _cancel_idle_ledger(ledger, now):
        if ledger is None:
            return
        try:
            snapshot = ledger.snapshot()
            if (snapshot.get('status') == _budget.LEDGER_ACTIVE
                    and snapshot.get('active_attempt') is None):
                ledger.cancel_lease(now)
        except Exception:
            pass

    @staticmethod
    def _ledger_has_active_attempt(ledger):
        if ledger is None:
            return False
        try:
            snapshot = ledger.snapshot()
            return (isinstance(snapshot, Mapping)
                    and snapshot.get('active_attempt') is not None)
        except Exception:
            return True

    @staticmethod
    def _retry_available(ledger, attempt_kind, now):
        try:
            snapshot = ledger.snapshot()
            if (not isinstance(snapshot, Mapping)
                    or snapshot.get('status') != _budget.LEDGER_ACTIVE
                    or snapshot.get('active_attempt') is not None):
                return False
            outcomes = snapshot.get('last_outcomes')
            retries = snapshot.get('retries')
            limits = snapshot.get('limits')
            if (not isinstance(outcomes, Mapping) or not isinstance(retries, Mapping)
                    or not isinstance(limits, Mapping)):
                return False
            if outcomes.get(attempt_kind) not in _budget.RECOVERABLE_OUTCOMES:
                return False
            used = retries.get(attempt_kind)
            allowed = limits.get(attempt_kind + '_retries')
            if type(used) is not int or type(allowed) is not int or used >= allowed:
                return False
            return ledger.can_start(now) is True
        except Exception:
            return False

    def _abort_before_run(self, ledger, lease_id, now=None):
        if self._ledger_has_active_attempt(ledger):
            return False
        finish_now = self._finish_time(ledger)
        self._cancel_idle_ledger(ledger, finish_now)
        return self._cancel_lease(lease_id)

    def _abort_reserved_attempt(self, ledger, lease_id, kind, now=None):
        finish_now = self._finish_time(ledger)
        finalized = False
        try:
            ledger.finish_attempt(kind, finish_now,
                                  outcome=_budget.OUTCOME_ABNORMAL)
            finalized = True
        except Exception:
            finalized = False
        if finalized:
            try:
                snapshot = ledger.snapshot()
                if snapshot.get('status') == _budget.LEDGER_ACTIVE:
                    ledger.finish_lease(finish_now,
                                        status=_budget.LEDGER_CANCELED)
            except Exception:
                pass
        closed = self._cancel_lease(lease_id)
        return finalized, closed

    def _budget_outcome(self, outcome, primary_code):
        if outcome == 'COMPLETED':
            return _budget.OUTCOME_COMPLETED
        if outcome == 'EXECUTION_FAILED':
            if primary_code == 'WAIT_FAILED':
                return _budget.OUTCOME_INFRASTRUCTURE_ERROR
            return 'TEST_FAILED'
        if outcome in ('CREATE_FAILED', 'START_FAILED'):
            if primary_code != outcome:
                return _budget.OUTCOME_ABNORMAL
            return _budget.OUTCOME_INFRASTRUCTURE_ERROR
        if outcome == 'TIMEOUT':
            return _budget.OUTCOME_TIMED_OUT
        if outcome == 'CANCELED':
            return _budget.OUTCOME_CANCELED
        if outcome == 'BLOCKED':
            return _budget.OUTCOME_POLICY_DENIED
        return _budget.OUTCOME_ABNORMAL

    def _probe(self, executor, plan):
        try:
            probe = executor.probe()
        except Exception:
            return None, 'BLOCKED', 'ENVIRONMENT_UNAVAILABLE'
        if (not isinstance(probe, Mapping) or probe.get('ok') is not True
                or probe.get('status') != 'READY'):
            code = _safe_code(
                probe.get('code') if isinstance(probe, Mapping) else None,
                'ENVIRONMENT_UNAVAILABLE')
            return None, 'BLOCKED', code
        if (probe.get('backend') != executor.backend
                or probe.get('synthetic') is not bool(executor.synthetic)):
            return None, 'BLOCKED', 'ENVIRONMENT_UNVERIFIED'
        observed = None
        if not executor.synthetic:
            capabilities = probe.get('capabilities')
            if (not isinstance(capabilities, Mapping)
                    or capabilities.get('verified') is not True):
                return None, 'BLOCKED', 'ENVIRONMENT_UNVERIFIED'
            if (capabilities.get('os') != plan.platform_os
                    or capabilities.get('architecture') != plan.platform_architecture):
                return None, 'BLOCKED', 'PLATFORM_MISMATCH'
            observed = capabilities.get('observed_capacity')
            if (not isinstance(observed, Mapping)
                    or not _strict_positive_int(observed.get('cpu_count'))
                    or not _strict_positive_int(observed.get('memory_bytes'))):
                return None, 'BLOCKED', 'HOST_CAPACITY_UNVERIFIED'
        return {'observed': observed}, None, None

    def _resolve_limits(self, plan, observed):
        effective_host = copy.deepcopy(self._host_capacity)
        if (observed is not None and isinstance(effective_host, Mapping)
                and effective_host.get('verified') is True):
            for key in ('cpu_count', 'memory_bytes'):
                existing = effective_host.get(key)
                if _strict_positive_int(existing):
                    effective_host[key] = min(existing, observed[key])
        try:
            resolved = _budget.check_limits(
                plan.profiles[0], admin_max=self._admin_max,
                host_capacity=effective_host,
                user_hard_caps=self._user_hard_caps,
                user_seconds=self._user_seconds, config=self._budget_config)
        except _budget.ExecutionBudgetError as exc:
            return None, 'BLOCKED', _safe_code(exc.code, 'LIMITS_INVALID'), []
        except Exception:
            return None, 'BLOCKED', 'LIMITS_INVALID', []
        if not isinstance(resolved, Mapping) or resolved.get('status') != _budget.STATUS_READY:
            gaps = []
            for gap in (resolved.get('gaps', []) if isinstance(resolved, Mapping) else []):
                if isinstance(gap, Mapping):
                    gaps.append({
                        'code': _safe_code(gap.get('code'), 'LIMIT_BLOCKED'),
                        'field': (gap.get('field') if isinstance(gap.get('field'), str)
                                  and re.fullmatch(r'[a-z][a-z0-9_]{0,63}', gap.get('field'))
                                  else 'limit'),
                    })
            return None, 'BLOCKED', 'LIMITS_BLOCKED', gaps
        limits = resolved.get('limits')
        if type(limits) is not _budget.Limits:
            return None, 'BLOCKED', 'LIMITS_INVALID', []
        return limits, None, None, []

    def _verify_snapshot_and_tests(self, plan, recipe):
        digest_hex = plan.source_sha256.split(':', 1)[1]
        path = self._snapshot_root / digest_hex
        try:
            manifest = _snapshot.verify_snapshot(
                path, expected_source_sha256=plan.source_sha256)
        except _snapshot.SnapshotError as exc:
            return _safe_code(getattr(exc, 'code', None), 'SNAPSHOT_INVALID'), None
        except Exception:
            return 'SNAPSHOT_INVALID', None
        if (not isinstance(manifest, Mapping)
                or manifest.get('source_sha256') != plan.source_sha256):
            return 'SNAPSHOT_INVALID', None
        entries = manifest.get('entries')
        if not isinstance(entries, list):
            return 'SNAPSHOT_INVALID', None
        by_path = {}
        for entry in entries:
            if isinstance(entry, Mapping) and isinstance(entry.get('path'), str):
                by_path[entry['path']] = entry
        for test_id in plan.test_ids:
            approved_path = recipe.test_paths.get(test_id)
            if approved_path is None:
                return 'TEST_NOT_APPROVED', None
            entry = by_path.get(approved_path)
            if not isinstance(entry, Mapping) or entry.get('type') != 'regular':
                return 'TEST_FILE_NOT_IN_SNAPSHOT', None
        if 'CMakeLists.txt' not in by_path:
            return 'RECIPE_PROJECT_FILE_NOT_IN_SNAPSHOT', None
        return None, path

    def _sanitize_commands(self, raw_commands):
        commands = []
        if isinstance(raw_commands, (list, tuple)):
            for item in list(raw_commands)[:64]:
                if not isinstance(item, Mapping):
                    continue
                argv = item.get('argv')
                if (not isinstance(argv, (list, tuple)) or not argv
                        or any(not isinstance(token, str) or not token
                               or len(token) > 256 or '\x00' in token
                               for token in argv)):
                    continue
                item_status = _safe_code(item.get('status'), 'EXECUTION_FAILED')
                item_code_raw = item.get('code')
                item_code = (None if item_code_raw is None else
                             _safe_code(item_code_raw, 'EXECUTOR_ERROR'))
                item_exit = item.get('exit_code')
                if type(item_exit) is not int or item_exit < 0:
                    item_exit = None
                item_cleanup = item.get('cleanup')
                if item_cleanup not in _CLEANUP_STATES:
                    item_cleanup = 'CLEANUP_PENDING'
                index = item.get('index')
                if type(index) is not int or index < 0:
                    index = len(commands)
                commands.append({
                    'index': index,
                    'argv': list(argv),
                    'status': item_status,
                    'code': item_code,
                    'exit_code': item_exit,
                    'cleanup': item_cleanup,
                    'started': item.get('started') is True,
                    'ok': item.get('ok') is True,
                })
        return commands

    def _sanitize_run_result(self, raw, prepared):
        """Project raw executor output onto fixed JSON-safe fields only."""
        fallback = {
            'ok': False, 'status': 'EXECUTION_FAILED',
            'code': 'EXECUTOR_PROTOCOL_ERROR', 'outcome': 'EXECUTION_FAILED',
            'outcome_code': 'EXECUTOR_PROTOCOL_ERROR', 'exit_code': None,
            'started': False, 'job_id': prepared.job_id,
            'cleanup': 'CLEANUP_PENDING', 'resource_ids': [],
            'remaining_resource_ids': [], 'missing': [],
            'synthetic': prepared.synthetic, 'simulated': True,
            'executed_real': False, 'backend': prepared.backend,
            'enforcement': (
                SYNTHETIC_ENFORCEMENT if prepared.synthetic
                else NOT_VERIFIED_ENFORCEMENT),
        }
        if not isinstance(raw, Mapping):
            return fallback
        if (raw.get('synthetic') is not bool(prepared.synthetic)
                or raw.get('job_id') not in (None, prepared.job_id)):
            return fallback
        status = _safe_code(raw.get('status'), 'EXECUTION_FAILED')
        outcome = _safe_code(raw.get('outcome'), status)
        raw_code = raw.get('code')
        code = None if raw_code is None else _safe_code(raw_code, 'EXECUTOR_ERROR')
        raw_outcome_code = raw.get('outcome_code')
        outcome_code = (None if raw_outcome_code is None else
                        _safe_code(raw_outcome_code, 'EXECUTOR_ERROR'))
        if (outcome_code is None
                and code in ('CREATE_FAILED', 'START_FAILED', 'WAIT_FAILED')):
            outcome_code = code
        exit_code = raw.get('exit_code')
        if type(exit_code) is not int or exit_code < 0:
            exit_code = None
        cleanup = raw.get('cleanup')
        if cleanup not in _CLEANUP_STATES:
            cleanup = 'CLEANUP_PENDING'

        def ids(value):
            if not isinstance(value, (list, tuple)):
                return []
            return [item for item in value
                    if isinstance(item, str) and _RESOURCE_ID_RE.fullmatch(item)]

        missing = raw.get('missing')
        if not isinstance(missing, (list, tuple)):
            missing = []
        missing = [item for item in missing
                   if isinstance(item, str)
                   and re.fullmatch(r'[a-z][a-z0-9_]{0,63}', item)]
        simulated = raw.get('simulated')
        if type(simulated) is not bool:
            simulated = bool(prepared.synthetic)
        if prepared.synthetic:
            simulated = True
        executed_real = raw.get('executed_real') is True
        if prepared.synthetic:
            executed_real = False
        if prepared.synthetic:
            enforcement = SYNTHETIC_ENFORCEMENT
        else:
            enforcement = (NOT_VERIFIED_ENFORCEMENT
                           if raw.get('enforcement') != _DOCKER_ENFORCEMENT
                           else _DOCKER_ENFORCEMENT)
        commands = self._sanitize_commands(raw.get('commands'))
        phase = prepared.phase if prepared.phase in ('build', 'test') else None
        return {
            'ok': raw.get('ok') is True,
            'status': status,
            'code': code,
            'outcome': outcome,
            'outcome_code': outcome_code,
            'exit_code': exit_code,
            'started': raw.get('started') is True,
            'job_id': prepared.job_id,
            'cleanup': cleanup,
            'resource_ids': ids(raw.get('resource_ids')),
            'remaining_resource_ids': ids(raw.get('remaining_resource_ids')),
            'missing': missing,
            'synthetic': bool(prepared.synthetic),
            'simulated': simulated,
            'executed_real': executed_real,
            'backend': prepared.backend,
            'enforcement': enforcement,
            'phase': phase,
            'commands': commands,
        }

    def _close_final_ledger_and_lease(self, ledger, lease_id, finish_now,
                                      closing_status):
        ledger_code = None
        if ledger is not None:
            try:
                snapshot = ledger.snapshot()
                if snapshot.get('status') == _budget.LEDGER_ACTIVE:
                    ledger.finish_lease(finish_now, status=closing_status)
            except Exception:
                ledger_code = 'BUDGET_CLOSE_FAILED'
        if closing_status == _budget.LEDGER_FINISHED:
            try:
                lease_closed = self._authority.finish_lease(lease_id) is True
            except Exception:
                lease_closed = False
        else:
            lease_closed = self._cancel_lease(lease_id)
        return lease_closed, ledger_code

    def _capture_budget(self, record, ledger):
        if ledger is None:
            record.attempts = None
            record.budget = None
            return
        try:
            snapshot = ledger.snapshot()
        except Exception:
            return
        record.attempts = _plain(snapshot.get('attempts'))
        record.budget = {
            'status': snapshot.get('status'),
            'attempts': _plain(snapshot.get('attempts')),
            'retries': _plain(snapshot.get('retries')),
            'limits': _plain(snapshot.get('limits')),
            'usage': _plain(snapshot.get('usage')),
        }

    # ------------------------------------------------------------------
    # One phase (build or test): authorize, probe, prepare, reserve, run
    # ------------------------------------------------------------------
    def _run_phase(self, record, phase, executor, plan, plan_dict,
                   snapshot_path, limits, ledger, lease, lease_id,
                   principal, now, mode, gate_request, *, recipe=None,
                   workspace=None):
        kind = 'build' if phase == 'build' else 'test'
        while True:
            reading = self._read_clock()
            if reading is None:
                self._cancel_idle_ledger(ledger, self._finish_time(ledger))
                self._cancel_lease(lease_id)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'CLOCK_UNAVAILABLE', 'result': None}
            try:
                current_now, remaining_now = self._effective_now(
                    ledger, reading)
            except Exception:
                self._cancel_idle_ledger(ledger, self._finish_time(ledger))
                self._cancel_lease(lease_id)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_UNAVAILABLE', 'result': None}
            lease_expires = lease.get('expires_at')
            if (remaining_now < 1
                    or type(lease_expires) is not int
                    or current_now >= lease_expires):
                code = ('BUDGET_EXHAUSTED' if remaining_now < 1
                        else 'LEASE_EXPIRED')
                self._cancel_idle_ledger(ledger, current_now)
                self._cancel_lease(lease_id)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': code, 'result': None}
            checked, status, code = self._authorize(
                plan_dict, kind, principal, current_now, mode, gate_request,
                lease_id=lease_id)
            if checked is None:
                finish_now = self._finish_time(ledger)
                self._cancel_idle_ledger(ledger, finish_now)
                self._cancel_lease(lease_id)
                return {'kind': 'denied', 'status': status, 'code': code,
                        'result': None}
            lease = checked
            probe, status, code = self._probe(executor, plan)
            if probe is None:
                finish_now = self._finish_time(ledger)
                self._cancel_idle_ledger(ledger, finish_now)
                self._cancel_lease(lease_id)
                return {'kind': 'blocked', 'status': status, 'code': code,
                        'result': None}
            try:
                if isinstance(executor, DockerExecutor):
                    # Recipe-aware path: fixed controller argv from the
                    # trusted recipe, never the Task-5 placeholder command.
                    if recipe is None or workspace is None:
                        raise ExecutorError(
                            'WORKSPACE_UNAVAILABLE',
                            'recipe workspace is unavailable')
                    prepared = executor.prepare_recipe(
                        plan, snapshot_dir=str(snapshot_path), limits=limits,
                        recipe=recipe, phase=phase,
                        workspace_dir=str(workspace.path))
                else:
                    prepared = executor.prepare(
                        plan, snapshot_dir=str(snapshot_path), limits=limits)
            except ExecutorError as exc:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': _safe_code(exc.code, 'PREPARATION_FAILED'),
                        'result': None}
            except Exception:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'PREPARATION_FAILED', 'result': None}
            if (type(prepared) is not PreparedJob
                    or prepared.backend != executor.backend
                    or prepared.synthetic is not bool(executor.synthetic)
                    or prepared.plan_id != plan.plan_id
                    or (isinstance(executor, DockerExecutor) and (
                        not prepared.steps or prepared.phase != phase))):
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'PREPARATION_FAILED', 'result': None}
            if phase == 'build':
                record.status = 'BUILDING'
            else:
                record.status = 'TESTING'
            reading = self._read_clock()
            if reading is None:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'CLOCK_UNAVAILABLE', 'result': None}
            try:
                current_now, remaining_now = self._effective_now(
                    ledger, reading)
            except Exception:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_UNAVAILABLE', 'result': None}
            if remaining_now < 1:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_EXHAUSTED', 'result': None}
            try:
                reservation = ledger.reserve_attempt(kind, current_now)
            except _budget.ExecutionBudgetError as exc:
                code = _safe_code(exc.code, 'BUDGET_BLOCKED')
                if code == 'ATTEMPT_IN_PROGRESS':
                    return {'kind': 'blocked', 'status': 'BLOCKED',
                            'code': code, 'result': None,
                            'keep_active': True}
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': code, 'result': None}
            except Exception:
                self._abort_before_run(ledger, lease_id, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_UNAVAILABLE', 'result': None}
            lease_expires = lease.get('expires_at')
            reading = self._read_clock()
            if reading is None:
                finalized, _closed = self._abort_reserved_attempt(
                    ledger, lease_id, kind, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'CLOCK_UNAVAILABLE', 'result': None,
                        'budget': {
                            'attempt_number': reservation.get('number'),
                            'retry': bool(reservation.get('retry')),
                            'outcome': _budget.OUTCOME_ABNORMAL,
                            'finalized': finalized,
                            'limits': limits.as_dict()}}
            try:
                start_now, _placeholder_remaining = self._effective_now(
                    ledger, reading)
                current_now = start_now
            except Exception:
                finalized, _closed = self._abort_reserved_attempt(
                    ledger, lease_id, kind, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_UNAVAILABLE', 'result': None,
                        'budget': {
                            'attempt_number': reservation.get('number'),
                            'retry': bool(reservation.get('retry')),
                            'outcome': _budget.OUTCOME_ABNORMAL,
                            'finalized': finalized,
                            'limits': limits.as_dict()}}
            try:
                remaining = ledger.remaining(current_now)
                if type(remaining) is not int:
                    raise TypeError('remaining budget must be an integer')
                lease_remaining = (lease_expires - current_now
                                   if type(lease_expires) is int and type(current_now) is int
                                   else 0)
                timeout = min(remaining, limits.step_timeout_seconds, lease_remaining)
                if type(timeout) is not int:
                    raise TypeError('execution timeout must be an integer')
            except Exception:
                finalized, _closed = self._abort_reserved_attempt(
                    ledger, lease_id, kind, now)
                return {'kind': 'blocked', 'status': 'BLOCKED',
                        'code': 'BUDGET_UNAVAILABLE', 'result': None,
                        'budget': {'attempt_number': reservation.get('number')
                                   if type(reservation.get('number')) is int else None,
                                   'retry': bool(reservation.get('retry')),
                                   'outcome': _budget.OUTCOME_ABNORMAL,
                                   'finalized': finalized,
                                   'limits': limits.as_dict()}}
            if timeout < 1:
                if remaining < 1:
                    code = 'BUDGET_EXHAUSTED'
                elif lease_remaining < 1:
                    code = 'LEASE_EXPIRED'
                else:
                    code = 'INVALID_TIMEOUT'
                finalized, _closed = self._abort_reserved_attempt(
                    ledger, lease_id, kind, now)
                return {'kind': 'blocked', 'status': 'BLOCKED', 'code': code,
                        'result': None,
                        'budget': {'attempt_number': reservation.get('number')
                                   if type(reservation.get('number')) is int else None,
                                   'retry': bool(reservation.get('retry')),
                                   'outcome': _budget.OUTCOME_ABNORMAL,
                                   'finalized': finalized,
                                   'limits': limits.as_dict()}}
            with self._condition:
                record.current_executor = executor
                record.current_prepared_id = prepared.job_id
                record.current_phase = phase
                record.current_attempt_number = reservation.get('number')
                record.current_attempt_total = reservation.get('total_number')
                already_canceled = record.cancel_requested
            if already_canceled:
                try:
                    executor.cancel(prepared.job_id)
                except Exception:
                    pass
                raw_run = None
                if isinstance(executor, DockerExecutor) and prepared.steps:
                    # Recipe-aware executor projects the canceled phase with
                    # its full per-step NOT_RUN summary and verified state.
                    try:
                        raw_run = executor.run(
                            prepared, timeout_seconds=timeout,
                            clock_deadline=current_now + timeout,
                            clock_highwater=current_now)
                    except Exception:
                        raw_run = None
                if not isinstance(raw_run, Mapping):
                    raw_run = {
                        'ok': True, 'status': 'CANCELED', 'code': 'CANCELED',
                        'outcome': 'CANCELED', 'outcome_code': 'CANCELED',
                        'exit_code': None, 'started': False,
                        'job_id': prepared.job_id, 'cleanup': 'CLEAN',
                        'resource_ids': [], 'remaining_resource_ids': [],
                        'missing': [], 'synthetic': prepared.synthetic,
                        'simulated': True, 'executed_real': False,
                        'backend': prepared.backend,
                    }
            else:
                try:
                    if isinstance(executor, DockerExecutor):
                        raw_run = executor.run(
                            prepared, timeout_seconds=timeout,
                            clock_deadline=current_now + timeout,
                            clock_highwater=current_now)
                    else:
                        raw_run = executor.run(
                            prepared, timeout_seconds=timeout)
                except Exception:
                    try:
                        reconciled = executor.reconcile(prepared.job_id)
                    except Exception:
                        reconciled = None
                    cleanup = 'CLEANUP_PENDING'
                    resource_ids = [prepared.job_id]
                    remaining_ids = [prepared.job_id]
                    if isinstance(reconciled, Mapping):
                        cleanup = reconciled.get('cleanup')
                        resource_ids = reconciled.get('resource_ids')
                        remaining_ids = reconciled.get('remaining_resource_ids')
                        if cleanup not in _CLEANUP_STATES:
                            cleanup = 'CLEANUP_PENDING'
                    raw_run = {
                        'ok': False, 'status': 'EXECUTION_FAILED',
                        'code': 'EXECUTOR_ERROR', 'outcome': 'EXECUTION_FAILED',
                        'outcome_code': 'EXECUTOR_ERROR', 'exit_code': None,
                        'started': False, 'job_id': prepared.job_id,
                        'cleanup': cleanup, 'resource_ids': resource_ids,
                        'remaining_resource_ids': remaining_ids,
                        'synthetic': prepared.synthetic,
                        'simulated': True, 'executed_real': False,
                    }
            with self._condition:
                record.current_executor = None
                record.current_prepared_id = None
                record.current_phase = None
                record.current_attempt_number = None
                record.current_attempt_total = None
                cancel_requested_during_run = record.cancel_requested
            run_result = self._sanitize_run_result(raw_run, prepared)
            status_res = run_result['status']
            outcome = run_result['outcome']
            primary_code = run_result['outcome_code']
            cleanup = run_result['cleanup']
            # A cancellation accepted while the attempt was in flight is
            # terminal even if a racing backend reported a clean completion.
            if (cancel_requested_during_run and cleanup == 'CLEAN'
                    and status_res not in ('CANCELED', 'TIMEOUT')):
                run_result['ok'] = False
                run_result['status'] = 'CANCELED'
                run_result['code'] = 'CANCELED'
                run_result['outcome'] = 'CANCELED'
                run_result['outcome_code'] = 'CANCELED'
                status_res = 'CANCELED'
                outcome = 'CANCELED'
                primary_code = 'CANCELED'
            budget_outcome = self._budget_outcome(outcome, primary_code)
            finish_now, finish_sampled = self._finish_reading(ledger)
            finalized = False
            finish_code = None
            try:
                ledger.finish_attempt(kind, finish_now, outcome=budget_outcome)
                finalized = True
            except _budget.ExecutionBudgetError as exc:
                finish_code = _safe_code(exc.code, 'BUDGET_FINALIZATION_FAILED')
            except Exception:
                finish_code = 'BUDGET_FINALIZATION_FAILED'
            would_retry = bool(
                budget_outcome == _budget.OUTCOME_INFRASTRUCTURE_ERROR
                and primary_code in ('CREATE_FAILED', 'START_FAILED', 'WAIT_FAILED')
                and cleanup in ('CLEAN', 'NOT_APPLICABLE')
                and run_result['remaining_resource_ids'] == []
                and finalized
                and self._retry_available(ledger, kind, finish_now))
            retryable = would_retry and finish_sampled
            budget_info = {
                'attempt_number': reservation.get('number')
                if type(reservation.get('number')) is int else None,
                'retry': bool(reservation.get('retry')),
                'outcome': budget_outcome,
                'finalized': finalized,
                'limits': limits.as_dict(),
            }
            if finish_code is not None:
                budget_info['code'] = finish_code
            result = dict(run_result)
            result['budget'] = budget_info
            success = (status_res == 'COMPLETED' and run_result['ok'] is True
                       and cleanup == 'CLEAN'
                       and budget_outcome == _budget.OUTCOME_COMPLETED)
            clock_blocked = bool(
                not finish_sampled and (success or would_retry))
            if clock_blocked:
                result['status'] = 'BLOCKED'
                result['code'] = 'CLOCK_UNAVAILABLE'
                result['ok'] = False
            with self._condition:
                if phase == 'build':
                    record.build = result
                else:
                    record.test = result
                record.backend = prepared.backend
                if (cleanup == 'CLEANUP_PENDING'
                        or result.get('remaining_resource_ids')):
                    record.pending_cleanups[phase] = (executor,
                                                      prepared.job_id)
            if retryable:
                # Same active lease and ledger; the next loop iteration
                # rechecks action authorization and consumes one retry.
                continue
            if success and finish_sampled:
                # Keep ledger and lease ACTIVE for the next phase/final close.
                return {'kind': 'success', 'result': result,
                        'budget_outcome': budget_outcome}
            closing_status = (
                _budget.LEDGER_FINISHED
                if (finish_sampled and cleanup == 'CLEAN'
                    and budget_outcome in (_budget.OUTCOME_COMPLETED, 'TEST_FAILED'))
                else _budget.LEDGER_CANCELED)
            _lease_closed, ledger_code = self._close_final_ledger_and_lease(
                ledger, lease_id, finish_now, closing_status)
            if ledger_code is not None:
                result['budget']['close_code'] = ledger_code
                if phase == 'build':
                    record.build = result
                else:
                    record.test = result
            return {'kind': 'terminal', 'result': result,
                    'status': 'BLOCKED' if clock_blocked else status_res,
                    'code': 'CLOCK_UNAVAILABLE' if clock_blocked else primary_code,
                    'cleanup': cleanup, 'budget_outcome': budget_outcome}

    def _map_build_failure(self, outcome):
        if outcome['kind'] in ('denied', 'blocked'):
            return outcome['status'], outcome['code']
        result = outcome.get('result') or {}
        raw_status = result.get('status')
        cleanup = result.get('cleanup')
        if cleanup == 'CLEANUP_PENDING' or raw_status == 'CLEANUP_PENDING':
            return 'CLEANUP_PENDING', _safe_code(
                result.get('code'), 'CLEANUP_FAILED')
        if raw_status == 'TIMEOUT':
            return 'TIMEOUT', 'TIMEOUT'
        if raw_status == 'CANCELED':
            return 'CANCELLED', 'CANCELED'
        if raw_status == 'BLOCKED':
            return 'BLOCKED', _safe_code(result.get('code'), 'BLOCKED')
        if raw_status == 'EXECUTION_FAILED':
            return 'BUILD_FAILED', 'BUILD_FAILED'
        return 'EXECUTION_FAILED', _safe_code(
            result.get('code'), 'EXECUTION_FAILED')

    def _map_test_failure(self, outcome):
        if outcome['kind'] in ('denied', 'blocked'):
            return outcome['status'], outcome['code']
        result = outcome.get('result') or {}
        raw_status = result.get('status')
        cleanup = result.get('cleanup')
        if cleanup == 'CLEANUP_PENDING' or raw_status == 'CLEANUP_PENDING':
            return 'CLEANUP_PENDING', _safe_code(
                result.get('code'), 'CLEANUP_FAILED')
        if raw_status == 'TIMEOUT':
            return 'TIMEOUT', 'TIMEOUT'
        if raw_status == 'CANCELED':
            return 'CANCELLED', 'CANCELED'
        if raw_status == 'BLOCKED':
            return 'BLOCKED', _safe_code(result.get('code'), 'BLOCKED')
        if raw_status == 'EXECUTION_FAILED':
            return 'EXECUTION_FAILED', _safe_code(
                result.get('code'), 'EXECUTION_FAILED')
        return 'EXECUTION_FAILED', _safe_code(
            result.get('code'), 'EXECUTION_FAILED')

    def _containers_proven_removed(self, record):
        """True only when every owned container of this job is known gone."""
        if getattr(record, 'pending_cleanups', None):
            return False
        for phase in ('build', 'test'):
            result = getattr(record, phase, None)
            if not isinstance(result, Mapping):
                continue
            cleanup = result.get('cleanup')
            if cleanup not in ('CLEAN', 'NOT_APPLICABLE'):
                return False
            remaining = result.get('remaining_resource_ids')
            if isinstance(remaining, (list, tuple)) and remaining:
                return False
        return True

    def _cleanup_record_workspace(self, record):
        handle = getattr(record, 'workspace', None)
        if handle is None:
            return
        if self._ledger_has_active_attempt(getattr(record, 'ledger', None)):
            record.workspace_cleanup = 'CLEANUP_PENDING'
            return
        if not self._containers_proven_removed(record):
            # A mounted workspace must never be removed while an owned
            # container may still be running or its REMOVAL is unproven.
            # Keep the live handle for a later safe reconcile retry.
            record.workspace_cleanup = 'CLEANUP_PENDING'
            return
        try:
            cleanup = handle.cleanup()
        except Exception:
            cleanup = 'CLEANUP_PENDING'
        if cleanup == 'CLEAN':
            record.workspace_cleanup = 'CLEAN'
            record.workspace = None
        else:
            # Refused/unsafe/incomplete cleanup keeps the handle so retry
            # cannot silently lose the only lock/marker owner.
            record.workspace_cleanup = 'CLEANUP_PENDING'

    def _settle_attempt_authority(self, record):
        """Write the reconciled tombstone before allowing journal removal."""
        if not self._authority_attempts():
            return True
        try:
            previous = self._authority.get_attempt(record.job_id)
            if previous is None:
                return True
            # Bind the compare-and-set to the attempt this job record itself
            # registered. Never tombstone a newer attempt discovered merely
            # by re-reading the shared authority store.
            attempt_id = getattr(record, 'attempt_id', None)
            if not isinstance(attempt_id, str) or not attempt_id:
                return False
            owner_token = (getattr(record, 'attempt_owner_token', None)
                           or (previous.get('owner_token')
                               if isinstance(previous, Mapping) else None))
            self._authority.reconcile_attempt(
                record.job_id, owner_token=owner_token,
                attempt_id=attempt_id, lease_id=record.lease_id)
            return True
        except Exception:
            return False

    def _finalize_record(self, record, status, code, ok, ledger):
        with _job_registry_lock(record.job_id):
            self._cleanup_record_workspace(record)
            pending_terminal = None
            if (record.workspace_cleanup == 'CLEANUP_PENDING'
                    and status == 'COMPLETED'):
                pending_terminal = ('COMPLETED', None, True)
                status = 'CLEANUP_PENDING'
                code = 'WORKSPACE_CLEANUP_FAILED'
                ok = False
            persisted = False
            with self._condition:
                if pending_terminal is not None:
                    record.pending_terminal = pending_terminal
                record.status = status
                record.code = code
                record.ok = bool(ok)
                record.terminal = True
                self._capture_budget(record, ledger)
                try:
                    self._persist_record(record)
                    persisted = True
                except JobsError as exc:
                    # Do not return a completed snapshot when durable state could
                    # not be committed (for example a planted symlink or unsafe
                    # registry permissions); fail closed.
                    code_value = _safe_code(exc.code, 'JOBS_REGISTRY_UNAVAILABLE')
                    record.status = 'BLOCKED'
                    record.code = code_value
                    record.ok = False
                    record.gaps.append({
                        'code': code_value,
                        'message': 'terminal job state could not be persisted',
                    })
                self._condition.notify_all()
        try:
            if (persisted and record.status in (
                    'COMPLETED', 'BUILD_FAILED', 'EXECUTION_FAILED',
                    'TIMEOUT', 'CANCELLED', 'BLOCKED')
                    and self._containers_proven_removed(record)
                    and record.workspace_cleanup != 'CLEANUP_PENDING'
                    and not self._ledger_has_active_attempt(ledger)
                    and self._settle_attempt_authority(record)):
                _journal.clear_journal(self._run_dir, record.job_id)
                self._release_project_slot(record)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Public submit / execute
    # ------------------------------------------------------------------
    def submit(self, plan_id, finding_ids, *, principal, now, mode='auto',
               gate_request=None, context=None):
        """Attach Finding(s) to one shared project job and execute if new."""
        normalized_findings = self._normalize_findings(finding_ids)
        if normalized_findings is None:
            return self._denial('REJECTED', 'INVALID_REQUEST')
        try:
            frozen, plan_dict = self._resolve_plan(plan_id)
        except JobsError as exc:
            return self._denial('BLOCKED', exc.code, plan_id=plan_id,
                                finding_ids=normalized_findings)
        plan_id = frozen.plan_id
        finding_code = self._validate_findings_exist(frozen, normalized_findings)
        if finding_code is not None:
            if finding_code == 'UNKNOWN_FINDING':
                return self._denial(
                    'REJECTED', finding_code, plan_id=plan_id,
                    run_id=frozen.run_id, project_id=frozen.project_id,
                    recipe_id=frozen.recipe_id,
                    finding_ids=normalized_findings)
            return self._denial(
                'BLOCKED', finding_code, plan_id=plan_id,
                run_id=frozen.run_id, project_id=frozen.project_id,
                recipe_id=frozen.recipe_id, finding_ids=normalized_findings)
        catalog_for_recipe = self._catalog
        if catalog_for_recipe is None and self._approved_tests is not None:
            catalog_for_recipe = self._approved_tests
        try:
            recipe = _recipes.resolve_for_plan(
                plan_dict, catalog=catalog_for_recipe, recipes=self._recipes)
        except _recipes.RecipeError as exc:
            return self._no_test_available(
                exc.code, exc.message, plan_id=plan_id, run_id=frozen.run_id,
                project_id=frozen.project_id, recipe_id=frozen.recipe_id,
                finding_ids=normalized_findings)
        if self._approved_tests is not None:
            for test_id in frozen.test_ids:
                approved_path = recipe.test_paths.get(test_id)
                if test_id not in self._approved_tests:
                    return self._no_test_available(
                        'TEST_NOT_APPROVED',
                        'test id is not present in the trusted approved catalog',
                        plan_id=plan_id, run_id=frozen.run_id,
                        project_id=frozen.project_id, recipe_id=frozen.recipe_id,
                        finding_ids=normalized_findings)
                if self._approved_tests.get(test_id) != approved_path:
                    return self._no_test_available(
                        'TEST_PATH_NOT_APPROVED',
                        'test path does not match the trusted approved catalog',
                        plan_id=plan_id, run_id=frozen.run_id,
                        project_id=frozen.project_id, recipe_id=frozen.recipe_id,
                        finding_ids=normalized_findings)
        try:
            normalized_context = self._normalize_context(recipe, context)
        except JobsError as exc:
            return self._denial('BLOCKED', exc.code, plan_id=plan_id,
                                run_id=frozen.run_id,
                                project_id=frozen.project_id,
                                recipe_id=frozen.recipe_id,
                                finding_ids=normalized_findings)
        try:
            job_id, identity = self._derive_identity(
                frozen, plan_dict, normalized_context, recipe)
        except JobsError as exc:
            if exc.code in ('IMAGE_RECIPE_UNAVAILABLE', 'CACHE_KEY_UNAVAILABLE'):
                return self._no_test_available(
                    exc.code, exc.message, plan_id=plan_id, run_id=frozen.run_id,
                    project_id=frozen.project_id, recipe_id=frozen.recipe_id,
                    finding_ids=normalized_findings)
            return self._denial('BLOCKED', exc.code, plan_id=plan_id,
                                run_id=frozen.run_id,
                                project_id=frozen.project_id,
                                recipe_id=frozen.recipe_id,
                                finding_ids=normalized_findings)
        # Existing job for this run + cache identity: attach without any
        # additional authorization, probe, prepare, reserve or execution.
        # Terminal attach always reloads and merges persisted associations
        # under the shared per-job lock before persisting, so a stale manager
        # can never overwrite another fresh instance's attachments.
        while True:
            with self._condition:
                existing = self._jobs.get(job_id)
                if existing is not None and not existing.terminal:
                    self._condition.wait(timeout=5)
                    continue
            if existing is not None:
                return self._attach_existing(
                    job_id, normalized_findings, frozen, identity, plan_id)
            try:
                loaded = self._load_job_from_disk(job_id)
            except JobsError as exc:
                return self._denial('BLOCKED', exc.code, plan_id=plan_id,
                                    run_id=frozen.run_id,
                                    project_id=frozen.project_id,
                                    recipe_id=frozen.recipe_id,
                                    finding_ids=normalized_findings,
                                    build_key=identity['build_key'],
                                    test_key=identity['test_key'])
            if loaded is not None:
                continue
            with self._condition:
                if job_id in self._jobs:
                    continue
                record = _JobRecord(
                    job_id=job_id, run_id=frozen.run_id,
                    project_id=frozen.project_id, plan_id=plan_id,
                    recipe_id=frozen.recipe_id,
                    build_key=identity['build_key'],
                    test_key=identity['test_key'],
                    lease_id=None, finding_ids=normalized_findings)
                record.recipe_version = identity.get('recipe_version')
                record.recipe_commands_digest = identity.get(
                    'recipe_commands_digest')
                record.status = 'AWAITING_APPROVAL'
                self._jobs[job_id] = record
                break
        try:
            return self._execute_new_job(
                record, frozen, plan_dict, recipe, normalized_findings,
                principal=principal, now=now, mode=mode,
                gate_request=gate_request)
        except Exception:
            aborted = False
            with self._condition:
                if self._jobs.get(job_id) is record and not record.terminal:
                    # Unexpected internal failure: fail closed, never leave a
                    # placeholder that a later Finding could mistake as done.
                    finish_now = self._finish_time(record.ledger)
                    if not self._ledger_has_active_attempt(record.ledger):
                        self._cancel_idle_ledger(record.ledger, finish_now)
                        if record.lease_id is not None:
                            self._cancel_lease(record.lease_id)
                    if self._containers_proven_removed(record):
                        try:
                            self._cleanup_record_workspace(record)
                        except Exception:
                            pass
                    del self._jobs[job_id]
                    record.status = 'BLOCKED'
                    record.code = 'INTERNAL_ERROR'
                    record.terminal = True
                    aborted = True
                    self._condition.notify_all()
            if (aborted
                    and self._containers_proven_removed(record)
                    and record.workspace_cleanup != 'CLEANUP_PENDING'
                    and not self._ledger_has_active_attempt(record.ledger)):
                self._release_project_slot(record)
            return self._denial('BLOCKED', 'INTERNAL_ERROR', plan_id=plan_id,
                                run_id=frozen.run_id,
                                project_id=frozen.project_id,
                                recipe_id=frozen.recipe_id,
                                finding_ids=normalized_findings)

    execute = submit

    def _attach_existing(self, job_id, normalized_findings, frozen, identity,
                         plan_id):
        """Attach findings to a terminal job after reloading latest disk state."""
        with _job_registry_lock(job_id):
            try:
                fresh = self._read_job_record_from_disk(job_id)
            except JobsError as exc:
                return self._denial(
                    'BLOCKED',
                    _safe_code(exc.code, 'JOBS_REGISTRY_UNAVAILABLE'),
                    plan_id=plan_id, run_id=frozen.run_id,
                    project_id=frozen.project_id, recipe_id=frozen.recipe_id,
                    finding_ids=normalized_findings,
                    build_key=identity['build_key'],
                    test_key=identity['test_key'])
            with self._condition:
                existing = self._jobs.get(job_id)
                if existing is not None and not existing.terminal:
                    # A concurrently active local record is the authority;
                    # merge the attachment in memory and let its final
                    # persistence include it.
                    existing.add_findings(normalized_findings)
                    return self._snapshot(existing)
                if fresh is not None:
                    if existing is None:
                        self._jobs[job_id] = fresh
                        canonical = fresh
                    else:
                        self._merge_persisted_into(existing, fresh)
                        canonical = existing
                else:
                    canonical = existing
                if canonical is None:
                    return self._denial(
                        'BLOCKED', 'JOBS_REGISTRY_UNAVAILABLE',
                        plan_id=plan_id, run_id=frozen.run_id,
                        project_id=frozen.project_id,
                        recipe_id=frozen.recipe_id,
                        finding_ids=normalized_findings,
                        build_key=identity['build_key'],
                        test_key=identity['test_key'])
                added = [item for item in normalized_findings
                         if item not in canonical.finding_ids]
                canonical.add_findings(normalized_findings)
                if canonical.terminal and added:
                    try:
                        self._persist_record(canonical)
                    except JobsError as exc:
                        canonical.finding_ids.difference_update(added)
                        return self._denial(
                            'BLOCKED',
                            _safe_code(exc.code, 'JOBS_REGISTRY_UNAVAILABLE'),
                            plan_id=plan_id, run_id=frozen.run_id,
                            project_id=frozen.project_id,
                            recipe_id=frozen.recipe_id,
                            finding_ids=normalized_findings,
                            build_key=canonical.build_key,
                            test_key=canonical.test_key)
                return self._snapshot(canonical)

    def _no_test_available(self, code, message, *, plan_id, run_id,
                           project_id, recipe_id, finding_ids):
        return self._denial(
            'NO_TEST_AVAILABLE', code, plan_id=plan_id, run_id=run_id,
            project_id=project_id, recipe_id=recipe_id,
            finding_ids=finding_ids,
            gaps=({
                'code': code,
                'message': message,
                'next_action': (
                    'provide an approved controller recipe and a trusted test '
                    'catalog authorizing the exact test ids and paths'),
            },))

    def _discard_placeholder(self, record):
        removed = False
        with self._condition:
            if self._jobs.get(record.job_id) is record and not record.terminal:
                del self._jobs[record.job_id]
                self._condition.notify_all()
                removed = True
        if removed:
            self._release_project_slot(record)

    def _abort_phase_journal_failure(self, record, ledger, lease_id):
        """Finish a job whose BUILDING/TESTING journal write failed."""
        code = 'RECOVERY_JOURNAL_UNAVAILABLE'
        try:
            finish_now = self._finish_time(ledger)
            if self._ledger_has_active_attempt(ledger):
                record.workspace_cleanup = 'CLEANUP_PENDING'
                status = 'CLEANUP_PENDING'
            else:
                self._cancel_idle_ledger(ledger, finish_now)
                self._cancel_lease(lease_id)
                self._cleanup_record_workspace(record)
                status = ('CLEANUP_PENDING'
                          if record.workspace_cleanup == 'CLEANUP_PENDING'
                          else 'BLOCKED')
            if status == 'CLEANUP_PENDING':
                record.pending_terminal = ('BLOCKED', code, False)
            record.gaps.append({
                'code': code,
                'message': 'phase recovery journal could not be persisted',
            })
            self._finalize_record(record, status, code, False, ledger)
            return self._snapshot(record)
        except Exception:
            # Last resort: release local waiters, but do not clear ownership
            # or the recovery journal unless the normal finalizer succeeded.
            with self._condition:
                record.status = 'BLOCKED'
                record.code = code
                record.ok = False
                record.terminal = True
                self._condition.notify_all()
            return self._snapshot(record)

    def _install_attempt_callbacks(self):
        """Install the controller-owned durable ownership recorder."""
        for executor in (self._build_executor, self._test_executor):
            if isinstance(executor, DockerExecutor) and callable(
                    getattr(executor, 'set_attempt_callback', None)):
                executor.set_attempt_callback(
                    lambda record, _executor=executor: self._record_attempt(record, _executor))

    def _authority_attempts(self, authority=None):
        candidate = authority or self._authority
        for name in ('record_attempt', 'get_attempt', 'reconcile_attempt'):
            if not callable(getattr(candidate, name, None)):
                return False
        return True

    def _project_slot_api(self, authority=None):
        candidate = authority or self._authority
        for name in ('acquire_project_slot', 'release_project_slot',
                     'get_project_slot'):
            if not callable(getattr(candidate, name, None)):
                return False
        return True

    def _release_project_slot(self, record):
        token = getattr(record, 'project_slot_token', None)
        generation = getattr(record, 'project_slot_generation', None)
        if (not isinstance(token, str) or type(generation) is not int
                or generation < 1):
            return False
        try:
            self._authority.release_project_slot(
                record.project_id, holder_token=token, generation=generation)
            return True
        except Exception:
            return False

    def _release_recorded_slot(self, record):
        """Release a slot recorded in a trusted attempt mapping."""
        if not isinstance(record, Mapping):
            return False
        project_id = record.get('project_id')
        token = record.get('project_slot_token')
        generation = record.get('project_slot_generation')
        if (not isinstance(project_id, str)
                or not isinstance(token, str)
                or type(generation) is not int or generation < 1):
            return False
        try:
            self._authority.release_project_slot(
                project_id, holder_token=token, generation=generation)
            return True
        except Exception:
            return False

    def _lookup_attempt_record(self, attempt_id):
        if isinstance(attempt_id, str):
            project_job_id = self._attempt_jobs.get(attempt_id)
            if project_job_id is not None:
                return self._jobs.get(project_job_id)
        for record in self._jobs.values():
            if (not record.terminal and record.current_executor is not None
                    and isinstance(record.current_prepared_id, str)
                    and record.current_prepared_id == attempt_id):
                return record
        return None

    def _record_attempt(self, info, executor):
        record = None
        with self._condition:
            record = self._lookup_attempt_record(info.get('job_id'))
        if record is None:
            raise JobsError('JOBS_REGISTRY_UNAVAILABLE',
                            'attempt ownership job is unavailable')
        if isinstance(info.get('job_id'), str):
            self._attempt_jobs[info['job_id']] = record.job_id
        record.attempt_owner_token = executor.owner_token
        if (info.get('plan_id') != record.plan_id
                or info.get('container_name') != 'rtc-' + str(info.get('job_id'))[4:]):
            raise JobsError('RECOVERY_OWNERSHIP_UNAVAILABLE',
                            'attempt ownership identity is inconsistent')
        payload = {
            'job_id': record.job_id,
            'run_id': record.run_id,
            'project_id': record.project_id,
            'plan_id': record.plan_id,
            'phase': info.get('phase'),
            'container_name': info.get('container_name'),
            'resource_id': info.get('resource_id'),
            'owned_ids': list(info.get('owned_ids') or []),
            'remaining': list(info.get('remaining') or []),
            'state': info.get('state'),
            'cleanup': info.get('cleanup'),
            'started': bool(info.get('started')),
            'owner_token': executor.owner_token,
            'project_slot_token': getattr(record, 'project_slot_token', None),
            'project_slot_generation': getattr(
                record, 'project_slot_generation', None),
        }
        payload['attempt_id'] = info.get('job_id')
        payload['attempt_number'] = record.current_attempt_number
        payload['attempt_total'] = record.current_attempt_total
        payload['backend'] = 'docker'
        # This is evidence from the executor that actually owned the
        # attempt.  Recovery uses it to avoid presenting a simulated test
        # runner as a real container execution.
        payload['simulated'] = not bool(
            getattr(executor, 'is_real_runner', False) is True)
        workspace_handle = getattr(record, 'workspace', None)
        lock_identity = getattr(workspace_handle, '_lock_identity', None)
        payload['workspace_lock'] = (
            {'dev': lock_identity[0], 'ino': lock_identity[1]}
            if isinstance(lock_identity, tuple) and len(lock_identity) == 2
            and all(type(item) is int for item in lock_identity) else None)
        try:
            self._authority.record_attempt(
                record.job_id, payload,
                owner_token=executor.owner_token,
                lease_id=record.lease_id)
            with self._condition:
                record.attempt_id = payload['attempt_id']
            _journal.bind_attempt(
                self._run_dir, record.job_id,
                attempt_id=payload['attempt_id'],
                attempt_number=payload.get('attempt_number'),
                lease_id=record.lease_id, plan_id=record.plan_id,
                phase=payload.get('phase'))
        except Exception as exc:
            raise JobsError('RECOVERY_OWNERSHIP_UNAVAILABLE',
                            'attempt ownership could not be persisted') from None

    def recover(self, *, job_id):
        """Explicitly reconcile one interrupted job after a process restart.

        The recovery journal v2, signed attempt ownership record and held
        workspace lock must all name the same run, plan, lease, phase and
        attempt.  Evidence of mismatch remains pending and issues no Docker
        command.  Recovery never creates, starts or reserves budget for work.
        """
        return self._recover_job(job_id, finalize=False)

    def _recover_job(self, job_id, *, finalize):
        if not isinstance(job_id, str) or re.fullmatch(
                r'job-[0-9a-f]{32}', job_id) is None:
            return self._denial('REJECTED', 'INVALID_REQUEST')
        journal_doc = None
        try:
            journal_doc = _journal.read_journal(self._run_dir, job_id)
        except Exception as exc:
            code = getattr(exc, 'code', 'RECOVERY_JOURNAL_INVALID')
            if code == 'RECOVERY_JOURNAL_MISSING':
                if finalize:
                    return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                            'reconciled': False,
                            'code': 'RECOVERY_JOURNAL_MISSING'}
                try:
                    if self._authority_attempts():
                        tombstone = self._authority.get_attempt(job_id)
                        if (isinstance(tombstone, Mapping)
                                and tombstone.get('state') == 'RECONCILED'
                                and tombstone.get('reconciled') is True):
                            self._release_recorded_slot(tombstone)
                            return {'job_id': job_id, 'cleanup': 'CLEAN',
                                    'reconciled': True, 'code': 'CANCELED',
                                    'executing': False}
                except Exception:
                    pass
                return {'job_id': job_id, 'cleanup': 'NOT_APPLICABLE',
                        'reconciled': False, 'code': 'RECOVERY_JOURNAL_MISSING'}
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': code}
        if journal_doc.get('schema_version') != _journal.JOURNAL_SCHEMA_VERSION:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'RECOVERY_JOURNAL_UNSUPPORTED'}
        if not self._authority_attempts():
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        try:
            record = self._authority.get_attempt(job_id)
        except Exception:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        if not isinstance(record, Mapping):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        attempt_id = record.get('attempt_id')
        lock_binding = record.get('workspace_lock')
        if (not isinstance(lock_binding, Mapping)
                or type(lock_binding.get('dev')) is not int
                or type(lock_binding.get('ino')) is not int):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        owner_tokens = {
            getattr(self._build_executor, 'owner_token', None),
            getattr(self._test_executor, 'owner_token', None),
        }
        strict_binding = (
            journal_doc.get('attempt_id') == attempt_id
            and record.get('phase') == journal_doc.get('phase')
            and record.get('attempt_number')
            == journal_doc.get('attempt_number'))
        stale_binding = self._stale_journal_transition_matches(
            job_id, record, journal_doc)
        lag_binding = self._journal_lag_matches(
            job_id, record, journal_doc)
        if (record.get('job_id') != job_id
                or not isinstance(attempt_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', attempt_id) is None
                or record.get('plan_id') != journal_doc.get('plan_id')
                or record.get('lease_id') != journal_doc.get('lease_id')
                or record.get('run_id') != journal_doc.get('run_id')
                or record.get('owner_token') not in owner_tokens
                or not (strict_binding or stale_binding or lag_binding)):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        adopted_no_resource = (
            lag_binding and self._attempt_has_no_resource(record))
        if (record.get('state') == 'RECONCILED'
                and record.get('reconciled') is True):
            if not finalize:
                try:
                    _journal.clear_journal(self._run_dir, job_id)
                except Exception:
                    return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                            'reconciled': False,
                            'code': 'RECOVERY_JOURNAL_UNAVAILABLE'}
                self._release_recorded_slot(record)
            return {'job_id': job_id, 'cleanup': 'CLEAN', 'reconciled': True,
                    'code': 'CANCELED', 'executing': False}
        resource_id = record.get('resource_id')
        container_name = record.get('container_name')
        if (not isinstance(resource_id, str)
                and not isinstance(container_name, str)):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        executor = self._test_executor if record.get('phase') == 'test' else self._build_executor
        if (not isinstance(executor, DockerExecutor)
                or record.get('owner_token') != executor.owner_token):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        # If all workspace metadata is absent, never create a replacement
        # lock and never call Docker. Only a trusted record that proves there
        # is no container/resource left may complete its tombstone directly.
        workspaces_root = self._jobs_dir / 'workspaces'
        workspace_path = workspaces_root / job_id
        marker_path = _workspace.marker_path(workspaces_root, job_id)
        lock_path = _workspace.lock_path(workspaces_root, job_id)
        any_workspace_artifacts = (
            os.path.lexists(workspace_path)
            or os.path.lexists(marker_path)
            or os.path.lexists(lock_path))
        if not any_workspace_artifacts:
            remaining = record.get('remaining')
            proven_clean = (record.get('cleanup') == 'CLEAN'
                            and isinstance(remaining, list) and not remaining)
            proven_no_resource = (
                record.get('state') == 'CREATE_FAILED'
                and record.get('cleanup') == 'NOT_APPLICABLE'
                and record.get('resource_id') is None
                and isinstance(record.get('owned_ids'), list)
                and not record.get('owned_ids')
                and isinstance(remaining, list) and not remaining)
            proven_no_resource = proven_no_resource or adopted_no_resource
            if not (proven_clean or proven_no_resource):
                return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                        'reconciled': False, 'code': 'WORKSPACE_UNAVAILABLE'}
            try:
                self._authority.reconcile_attempt(
                    job_id, owner_token=executor.owner_token,
                    attempt_id=record.get('attempt_id'),
                    lease_id=record.get('lease_id'))
                if not finalize:
                    _journal.clear_journal(self._run_dir, job_id)
            except Exception:
                return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                        'reconciled': False,
                        'code': 'RECOVERY_JOURNAL_UNAVAILABLE'}
            if not finalize:
                self._release_recorded_slot(record)
            return {'job_id': job_id, 'cleanup': 'CLEAN', 'reconciled': True,
                    'code': 'CANCELED', 'executing': False,
                    'workspace_cleanup': 'CLEAN'}
        # Acquire (and hold) the private workspace lock BEFORE any inspect,
        # kill or rm. A live old controller therefore cannot have its active
        # container removed by a second recovery instance.
        if not os.path.lexists(workspaces_root):
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'WORKSPACE_UNAVAILABLE'}
        try:
            workspace_guard = _workspace.BuildWorkspace.reclaim(
                workspaces_root, job_id=job_id,
                plan_id=record.get('plan_id'), run_id=record.get('run_id'),
                owner_token=executor.owner_token,
                expected_lock_identity=(lock_binding['dev'], lock_binding['ino']))
        except _workspace.WorkspaceError as exc:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False,
                    'code': _safe_code(exc.code, 'WORKSPACE_CLEANUP_FAILED')}
        except Exception:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'WORKSPACE_CLEANUP_FAILED'}
        try:
            return self._reconcile_verified_attempt(
                job_id, record, executor, workspace_guard, finalize=finalize,
                allow_no_resource=adopted_no_resource)
        finally:
            if workspace_guard is not None:
                workspace_guard._release_lock(unlink=False)

    def _reconcile_verified_attempt(self, job_id, record, executor,
                                    workspace_guard, *, finalize=False,
                                    allow_no_resource=False):
        """Docker/worktree cleanup after all trusted bindings were checked."""
        resource_id = record.get('resource_id')
        container_name = record.get('container_name')
        try:
            plan, _ = self._resolve_plan(record.get('plan_id'))
            proven_clean = (
                record.get('cleanup') == 'CLEAN'
                and isinstance(record.get('remaining'), list)
                and not record.get('remaining')
                and isinstance(resource_id, str)
                and _RESOURCE_ID_RE.fullmatch(resource_id) is not None)
            if proven_clean:
                owned = record.get('owned_ids')
                resource_ids = (
                    [item for item in owned
                     if isinstance(item, str)
                     and _RESOURCE_ID_RE.fullmatch(item) is not None]
                    if isinstance(owned, list) else [])
                raw = {'cleanup': 'CLEAN',
                       'resource_ids': resource_ids or [resource_id]}
            elif (allow_no_resource
                  and self._attempt_has_no_resource(record)):
                # The signed authority write completed inside _record_attempt,
                # but its journal binding did not. The callback therefore
                # never returned to the executor, so no container was created.
                raw = {'cleanup': 'CLEAN', 'resource_ids': []}
                resource_id = None
            elif isinstance(resource_id, str):
                raw = executor.reconcile_recorded_container(
                    job_id=job_id, plan=plan, owner_token=executor.owner_token,
                    resource_id=resource_id, container_name=container_name,
                    attempt_id=record.get('attempt_id'))
            else:
                probe = executor.inspect_named_pending(
                    job_id=job_id, plan=plan, owner_token=executor.owner_token,
                    container_name=container_name, attempt_id=record.get('attempt_id'))
                if (not isinstance(probe, Mapping)
                        or probe.get('code') is not None
                        or not isinstance(probe.get('resource_ids'), list)
                        or len(probe.get('resource_ids')) != 1
                        or not _RESOURCE_ID_RE.fullmatch(probe['resource_ids'][0])):
                    return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                            'reconciled': False,
                            'code': (probe.get('code') if isinstance(probe, Mapping)
                                     else None) or 'OWNERSHIP_UNVERIFIED'}
                candidate = probe['resource_ids'][0]
                updated = copy.deepcopy(dict(record))
                updated['resource_id'] = candidate
                updated['owned_ids'] = [candidate]
                updated['remaining'] = [candidate]
                self._authority.record_attempt(
                    job_id, updated, owner_token=executor.owner_token,
                    lease_id=record.get('lease_id'))
                record = updated
                resource_id = candidate
                raw = executor.reconcile_recorded_container(
                    job_id=job_id, plan=plan, owner_token=executor.owner_token,
                    resource_id=resource_id, container_name=container_name,
                    attempt_id=record.get('attempt_id'))
        except Exception:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        cleanup = raw.get('cleanup') if isinstance(raw, Mapping) else 'CLEANUP_PENDING'
        if cleanup != 'CLEAN':
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False,
                    'code': raw.get('code') if isinstance(raw, Mapping) else 'CLEANUP_FAILED'}
        # Record the proven removal before touching the workspace so a crash
        # during workspace cleanup resumes from a verified, absent container.
        updated = copy.deepcopy(dict(record))
        updated['resource_id'] = resource_id
        raw_ids = raw.get('resource_ids')
        if isinstance(raw_ids, list):
            updated['owned_ids'] = list(raw_ids)
        elif resource_id is not None:
            updated['owned_ids'] = [resource_id]
        else:
            updated['owned_ids'] = []
        updated['remaining'] = []
        updated['cleanup'] = 'CLEAN'
        try:
            self._authority.record_attempt(
                job_id, updated, owner_token=executor.owner_token,
                lease_id=record.get('lease_id'))
            record = updated
        except Exception:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'OWNERSHIP_UNVERIFIED'}
        # Container removal is proven. The recovery guard acquired the
        # workspace lock before any Docker side effect and still holds it.
        workspace_cleanup = 'NOT_APPLICABLE'
        if workspace_guard is not None:
            try:
                workspace_cleanup = workspace_guard.cleanup()
            except Exception:
                workspace_cleanup = 'CLEANUP_PENDING'
            if workspace_cleanup != 'CLEAN':
                return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                        'reconciled': False, 'code': 'WORKSPACE_CLEANUP_FAILED'}
        try:
            self._authority.reconcile_attempt(
                job_id, owner_token=executor.owner_token,
                attempt_id=record.get('attempt_id'),
                lease_id=record.get('lease_id'))
            if not finalize:
                _journal.clear_journal(self._run_dir, job_id)
        except Exception:
            return {'job_id': job_id, 'cleanup': 'CLEANUP_PENDING',
                    'reconciled': False, 'code': 'RECOVERY_JOURNAL_UNAVAILABLE'}
        if not finalize:
            self._release_recorded_slot(record)
        return {'job_id': job_id, 'cleanup': 'CLEAN', 'reconciled': True,
                'code': 'CANCELED', 'executing': False,
                'workspace_cleanup': workspace_cleanup}

    # ------------------------------------------------------------------
    # Crash-safe recovery and interrupted-job finalization
    # ------------------------------------------------------------------
    @staticmethod
    def _recovery_result(job_id, *, status, code, cleanup, reconciled,
                         settled, workspace_cleanup=None):
        return {
            'job_id': job_id,
            'status': status,
            'code': code,
            'cleanup': cleanup,
            'reconciled': bool(reconciled),
            'settled': bool(settled),
            'terminal': bool(settled),
            'workspace_cleanup': workspace_cleanup,
        }

    def _recovery_blocked(self, job_id, code, *, reconciled=False,
                          workspace_cleanup=None):
        return self._recovery_result(
            job_id, status='BLOCKED',
            code=_safe_code(code, 'RECOVERY_FAILED'),
            cleanup='CLEANUP_PENDING', reconciled=reconciled, settled=False,
            workspace_cleanup=workspace_cleanup)

    @staticmethod
    def _ledger_matches_attempt(snapshot, attempt):
        return (
            isinstance(snapshot, Mapping)
            and isinstance(attempt, Mapping)
            and snapshot.get('run_id') == attempt.get('run_id')
            and snapshot.get('plan_digest') == attempt.get('plan_id')
            and snapshot.get('lease_id') == attempt.get('lease_id')
        )

    @staticmethod
    def _durable_record_matches(record, frozen, identity, attempt):
        if (not isinstance(record, _JobRecord) or not record.terminal
                or record.job_id != attempt.get('job_id')
                or record.run_id != frozen.run_id
                or record.project_id != frozen.project_id
                or record.plan_id != frozen.plan_id
                or record.recipe_id != frozen.recipe_id
                or record.lease_id != attempt.get('lease_id')):
            return False
        if (record.recipe_version != identity.get('recipe_version')
                or record.recipe_commands_digest
                != identity.get('recipe_commands_digest')
                or record.build_key != identity.get('build_key')
                or record.test_key != identity.get('test_key')):
            return False
        return True

    @staticmethod
    def _stale_journal_transition(attempt, journal_doc):
        """Journal names the next phase before its first attempt was signed."""
        return (
            isinstance(attempt, Mapping)
            and isinstance(journal_doc, Mapping)
            and journal_doc.get('state') == 'TESTING'
            and journal_doc.get('phase') == 'test'
            and journal_doc.get('attempt_id') is None
            and journal_doc.get('attempt_number') is None
            and attempt.get('phase') == 'build'
            and journal_doc.get('plan_id') == attempt.get('plan_id')
            and journal_doc.get('lease_id') == attempt.get('lease_id')
            and journal_doc.get('run_id') == attempt.get('run_id'))

    def _stale_journal_transition_matches(self, job_id, attempt, journal_doc):
        """Prove a build->test journal handoff from the immutable ledger."""
        if (not self._stale_journal_transition(attempt, journal_doc)
                or attempt.get('job_id') != job_id):
            return False
        snapshot, code = self._load_ledger_snapshot()
        if code is not None or not isinstance(snapshot, Mapping):
            return False
        if not self._ledger_matches_attempt(snapshot, attempt):
            return False
        attempts = snapshot.get('attempts')
        outcomes = snapshot.get('last_outcomes')
        if (not isinstance(attempts, Mapping)
                or not isinstance(outcomes, Mapping)):
            return False
        number = attempt.get('attempt_number')
        if type(number) is not int or number < 1:
            return False
        if attempts.get('build') != number or outcomes.get('build') is None:
            return False
        status = snapshot.get('status')
        active = snapshot.get('active_attempt')
        closed_test = (
            (attempts.get('test') == 0 and outcomes.get('test') is None)
            or (attempts.get('test') == 1
                and outcomes.get('test') == _budget.OUTCOME_ABNORMAL))
        if status == _budget.LEDGER_ACTIVE:
            if active is None:
                return closed_test
            if (not isinstance(active, Mapping)
                    or active.get('kind') != 'test'
                    or active.get('number') != 1
                    or attempts.get('test') != 1
                    or outcomes.get('test') is not None):
                return False
            return True
        if status == _budget.LEDGER_CANCELED:
            return active is None and closed_test
        return False

    @staticmethod
    def _strict_journal_attempt_binding(attempt, journal_doc):
        return (
            isinstance(attempt, Mapping)
            and isinstance(journal_doc, Mapping)
            and journal_doc.get('attempt_id') == attempt.get('attempt_id')
            and journal_doc.get('attempt_number')
            == attempt.get('attempt_number')
            and journal_doc.get('phase') == attempt.get('phase')
            and journal_doc.get('plan_id') == attempt.get('plan_id')
            and journal_doc.get('lease_id') == attempt.get('lease_id')
            and journal_doc.get('run_id') == attempt.get('run_id'))

    @staticmethod
    def _attempt_has_no_resource(attempt):
        return (
            isinstance(attempt, Mapping)
            and attempt.get('cleanup') == 'NOT_APPLICABLE'
            and attempt.get('resource_id') is None
            and isinstance(attempt.get('owned_ids'), list)
            and not attempt.get('owned_ids')
            and isinstance(attempt.get('remaining'), list)
            and not attempt.get('remaining'))

    def _signed_attempt_safe_to_adopt(self, attempt):
        remaining = attempt.get('remaining')
        if not isinstance(remaining, list) or remaining:
            return False
        cleanup = attempt.get('cleanup')
        if cleanup == 'CLEAN':
            return True
        return (cleanup == 'NOT_APPLICABLE'
                and self._attempt_has_no_resource(attempt))

    def _journal_lag_matches(self, job_id, attempt, journal_doc):
        """Accept authority/journal split-write lag only with ledger proof."""
        if not isinstance(attempt, Mapping) or not isinstance(journal_doc, Mapping):
            return False
        if attempt.get('job_id') != job_id:
            return False
        phase = attempt.get('phase')
        if phase not in ('build', 'test'):
            return False
        if journal_doc.get('phase') != phase:
            return False
        if journal_doc.get('plan_id') != attempt.get('plan_id'):
            return False
        if journal_doc.get('lease_id') != attempt.get('lease_id'):
            return False
        if journal_doc.get('run_id') != attempt.get('run_id'):
            return False
        if journal_doc.get('state') != (
                'BUILDING' if phase == 'build' else 'TESTING'):
            return False
        attempt_id = attempt.get('attempt_id')
        attempt_number = attempt.get('attempt_number')
        if (not isinstance(attempt_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', attempt_id) is None
                or type(attempt_number) is not int or attempt_number < 1):
            return False
        journal_attempt = journal_doc.get('attempt_id')
        journal_number = journal_doc.get('attempt_number')
        if journal_attempt is None:
            if journal_number is not None or attempt_number != 1:
                return False
        else:
            if (not isinstance(journal_attempt, str)
                    or re.fullmatch(r'job-[0-9a-f]{32}', journal_attempt) is None
                    or journal_attempt == attempt_id
                    or type(journal_number) is not int
                    or journal_number != attempt_number - 1
                    or attempt_number < 2):
                return False
        if not self._signed_attempt_safe_to_adopt(attempt):
            return False
        snapshot, code = self._load_ledger_snapshot()
        if code is not None or not isinstance(snapshot, Mapping):
            return False
        if not self._ledger_matches_attempt(snapshot, attempt):
            return False
        attempts = snapshot.get('attempts')
        retries = snapshot.get('retries')
        limits = snapshot.get('limits')
        outcomes = snapshot.get('last_outcomes')
        if any(not isinstance(item, Mapping)
               for item in (attempts, retries, limits, outcomes)):
            return False
        if (attempts.get(phase) != attempt_number
                or retries.get(phase) != attempt_number - 1):
            return False
        limit = limits.get(phase + '_retries')
        if (type(limit) is not int
                or retries.get(phase) > limit):
            return False
        status = snapshot.get('status')
        active = snapshot.get('active_attempt')
        if status == _budget.LEDGER_ACTIVE:
            if (not isinstance(active, Mapping)
                    or active.get('kind') != phase
                    or active.get('number') != attempt_number):
                return False
            if attempt_number > 1:
                if (outcomes.get(phase)
                        not in _budget.RECOVERABLE_OUTCOMES):
                    return False
            elif outcomes.get(phase) is not None:
                return False
            return True
        if status in (_budget.LEDGER_FINISHED, _budget.LEDGER_CANCELED):
            return (
                active is None
                and attempt.get('state') == 'RECONCILED'
                and attempt.get('reconciled') is True
                and attempt.get('cleanup') == 'CLEAN'
                and attempt.get('remaining') == [])
        return False

    def _valid_reconciled_attempt(self, attempt, journal_doc, job_id):
        if not isinstance(attempt, Mapping):
            return False
        if (attempt.get('job_id') != job_id
                or attempt.get('state') != 'RECONCILED'
                or attempt.get('reconciled') is not True
                or attempt.get('cleanup') != 'CLEAN'):
            return False
        remaining = attempt.get('remaining')
        if not isinstance(remaining, list) or remaining:
            return False
        phase = attempt.get('phase')
        if phase not in ('build', 'test'):
            return False
        executor = (self._test_executor if phase == 'test'
                    else self._build_executor)
        if (not isinstance(executor, DockerExecutor)
                or attempt.get('owner_token') != executor.owner_token):
            return False
        lock_binding = attempt.get('workspace_lock')
        if (not isinstance(lock_binding, Mapping)
                or type(lock_binding.get('dev')) is not int
            or type(lock_binding.get('ino')) is not int):
            return False
        if journal_doc is not None:
            attempt_id = attempt.get('attempt_id')
            strict = (
                isinstance(attempt_id, str)
                and re.fullmatch(r'job-[0-9a-f]{32}', attempt_id) is not None
                and journal_doc.get('attempt_id') == attempt_id
                and journal_doc.get('plan_id') == attempt.get('plan_id')
                and journal_doc.get('lease_id') == attempt.get('lease_id')
                and journal_doc.get('run_id') == attempt.get('run_id')
                and journal_doc.get('phase') == phase
                and journal_doc.get('attempt_number')
                == attempt.get('attempt_number'))
            if (not strict
                    and not self._stale_journal_transition_matches(
                        job_id, attempt, journal_doc)
                    and not self._journal_lag_matches(
                        job_id, attempt, journal_doc)):
                return False
        return True

    def _load_ledger_snapshot(self):
        """Read-only ledger snapshot; a missing ledger is not an error."""
        path = self._run_dir / 'execution' / 'ledger.json'
        if not os.path.lexists(path):
            return None, None
        try:
            ledger = _budget.BudgetLedger.load(
                self._run_dir, workspace_root=self._workspace_root)
            snapshot = ledger.snapshot()
        except _budget.ExecutionBudgetError as exc:
            return None, _safe_code(exc.code, 'BUDGET_UNAVAILABLE')
        except Exception:
            return None, 'BUDGET_UNAVAILABLE'
        if not isinstance(snapshot, Mapping):
            return None, 'BUDGET_UNAVAILABLE'
        return snapshot, None

    def _pending_recovery_attempt_kind(self, job_id, journal_doc, attempt,
                                       snapshot):
        """Return a ledger-reserved attempt kind that recovery may close."""
        if not isinstance(snapshot, Mapping):
            return None
        active = snapshot.get('active_attempt')
        if not isinstance(active, Mapping):
            return None
        kind = active.get('kind')
        number = active.get('number')
        if kind not in ('build', 'test') or type(number) is not int or number < 1:
            return None
        attempts = snapshot.get('attempts')
        outcomes = snapshot.get('last_outcomes')
        retries = snapshot.get('retries')
        limits = snapshot.get('limits')
        if (not isinstance(attempts, Mapping)
                or not isinstance(outcomes, Mapping)
                or not isinstance(retries, Mapping)
                or not isinstance(limits, Mapping)
                or attempts.get(kind) != number
                or retries.get(kind) != number - 1):
            return None
        limit = limits.get(kind + '_retries')
        if (type(limit) is not int
                or retries.get(kind) > limit):
            return None
        if number > 1:
            if outcomes.get(kind) not in _budget.RECOVERABLE_OUTCOMES:
                return None
        elif outcomes.get(kind) is not None:
            return None
        if (kind == attempt.get('phase')
                and type(attempt.get('attempt_number')) is int
                and number == attempt.get('attempt_number')):
            return kind
        if self._stale_journal_transition_matches(
                job_id, attempt, journal_doc):
            if kind == journal_doc.get('phase') and number == 1:
                return kind
            return None
        if (kind == attempt.get('phase')
                and journal_doc.get('phase') == kind
                and type(attempt.get('attempt_number')) is int
                and number == attempt.get('attempt_number') + 1
                and self._strict_journal_attempt_binding(
                    attempt, journal_doc)):
            return kind
        return None

    def _read_lease_for_attempt(self, attempt):
        lease_id = attempt.get('lease_id')
        if not isinstance(lease_id, str) or not lease_id:
            return None, 'LEASE_IDENTITY_MISMATCH'
        try:
            lease = self._authority.get_lease(lease_id)
        except Exception:
            return None, 'LEASE_UNAVAILABLE'
        if not isinstance(lease, Mapping):
            return None, 'LEASE_UNAVAILABLE'
        if (lease.get('lease_id') != lease_id
                or lease.get('plan_digest') != attempt.get('plan_id')
                or lease.get('run_id') != attempt.get('run_id')
                or lease.get('project_id') != attempt.get('project_id')):
            return None, 'LEASE_IDENTITY_MISMATCH'
        return lease, None

    def _read_recorded_project_slot(self, job_id, attempt):
        """Return the exact attempt-recorded slot after checking its identity."""
        token = attempt.get('project_slot_token')
        generation = attempt.get('project_slot_generation')
        project_id = attempt.get('project_id')
        if token is None and generation is None:
            getter = getattr(self._authority, 'get_project_slot_by_job', None)
            if callable(getter):
                try:
                    found = getter(job_id)
                except Exception:
                    return None, 'PROJECT_SLOT_UNAVAILABLE'
                if isinstance(found, Mapping):
                    return None, 'PROJECT_SLOT_UNVERIFIED'
            return None, None
        if (not isinstance(token, str)
                or re.fullmatch(r'slot-[0-9a-f]{32}', token) is None
                or type(generation) is not int or generation < 1
                or not isinstance(project_id, str)
                or re.fullmatch(r'[0-9a-f]{64}', project_id) is None):
            return None, 'PROJECT_SLOT_UNVERIFIED'
        if not self._project_slot_api():
            return None, 'PROJECT_SLOT_UNAVAILABLE'
        try:
            slot = self._authority.get_project_slot(project_id)
        except Exception:
            return None, 'PROJECT_SLOT_UNAVAILABLE'
        if not isinstance(slot, Mapping):
            return None, 'PROJECT_SLOT_UNVERIFIED'
        if (slot.get('holder_token') != token
                or slot.get('generation') != generation
                or slot.get('job_id') != job_id
                or slot.get('run_id') != attempt.get('run_id')
                or slot.get('plan_id') != attempt.get('plan_id')):
            return None, 'PROJECT_SLOT_IDENTITY_MISMATCH'
        if slot.get('state') not in ('ACTIVE', 'RELEASED'):
            return None, 'PROJECT_SLOT_IDENTITY_MISMATCH'
        return {
            'project_id': project_id, 'token': token,
            'generation': generation, 'state': slot.get('state'),
        }, None

    def _recovery_clock(self, ledger, now):
        if now is not None:
            if (type(now) is not int or now < 0 or now > 2 ** 63 - 1):
                return None, 'INVALID_TIME'
            return now, None
        reading, _sampled = self._finish_reading(ledger)
        if reading is None:
            return None, 'CLOCK_UNAVAILABLE'
        return reading, None

    def _preflight_recovered_accounting(self, job_id, attempt, journal_doc,
                                        interrupted):
        """Verify all accounting identities without writing any state."""
        lease, code = self._read_lease_for_attempt(attempt)
        if code is not None:
            return code
        lease_status = lease.get('status')
        if interrupted:
            if lease_status not in (_policy.LEASE_ACTIVE,
                                    _policy.LEASE_CANCELED,
                                    _policy.LEASE_FINISHED):
                return 'LEASE_STATE_MISMATCH'
        elif lease_status not in (_policy.LEASE_FINISHED,
                                  _policy.LEASE_CANCELED):
            return 'LEASE_STATE_MISMATCH'
        snapshot, code = self._load_ledger_snapshot()
        if code is not None:
            return code
        if snapshot is not None:
            if not self._ledger_matches_attempt(snapshot, attempt):
                return 'BUDGET_IDENTITY_MISMATCH'
            status = snapshot.get('status')
            active = snapshot.get('active_attempt')
            outcomes = snapshot.get('last_outcomes')
            if interrupted:
                if (attempt.get('phase') not in ('build', 'test')
                        or not isinstance(outcomes, Mapping)):
                    return 'BUDGET_IDENTITY_MISMATCH'
                if status in (_budget.LEDGER_FINISHED,
                              _budget.LEDGER_CANCELED):
                    if active is not None:
                        return 'LEDGER_STATE_MISMATCH'
                elif status == _budget.LEDGER_ACTIVE:
                    if active is not None:
                        if self._pending_recovery_attempt_kind(
                                job_id, journal_doc, attempt,
                                snapshot) is None:
                            return 'LEDGER_ATTEMPT_MISMATCH'
                else:
                    return 'LEDGER_STATE_MISMATCH'
            elif (status not in (_budget.LEDGER_FINISHED,
                                 _budget.LEDGER_CANCELED)
                    or active is not None):
                return 'LEDGER_STATE_MISMATCH'
        _slot, code = self._read_recorded_project_slot(job_id, attempt)
        return code

    def _close_interrupted_ledger(self, job_id, attempt, journal_doc, *, now):
        """Close the exact active attempt ABNORMAL, then the ledger CANCELED."""
        snapshot, code = self._load_ledger_snapshot()
        if code is not None:
            return code
        if snapshot is None:
            return None
        if not self._ledger_matches_attempt(snapshot, attempt):
            return 'BUDGET_IDENTITY_MISMATCH'
        if attempt.get('phase') not in ('build', 'test'):
            return 'LEDGER_IDENTITY_MISMATCH'
        status = snapshot.get('status')
        active = snapshot.get('active_attempt')
        if status in (_budget.LEDGER_FINISHED, _budget.LEDGER_CANCELED):
            if active is not None:
                return 'LEDGER_STATE_MISMATCH'
            return None
        if status != _budget.LEDGER_ACTIVE:
            return 'LEDGER_STATE_MISMATCH'
        try:
            ledger = _budget.BudgetLedger.load(
                self._run_dir, workspace_root=self._workspace_root)
            snapshot = ledger.snapshot()
        except _budget.ExecutionBudgetError as exc:
            return _safe_code(exc.code, 'BUDGET_UNAVAILABLE')
        except Exception:
            return 'BUDGET_UNAVAILABLE'
        if not self._ledger_matches_attempt(snapshot, attempt):
            return 'BUDGET_IDENTITY_MISMATCH'
        active = snapshot.get('active_attempt')
        if snapshot.get('status') != _budget.LEDGER_ACTIVE:
            return 'LEDGER_STATE_MISMATCH'
        if active is not None:
            kind = self._pending_recovery_attempt_kind(
                job_id, journal_doc, attempt, snapshot)
            if kind is None:
                return 'LEDGER_ATTEMPT_MISMATCH'
            close_now, code = self._recovery_clock(ledger, now)
            if code is not None:
                return code
            try:
                outcome = ledger.finish_attempt(
                    kind, close_now, outcome=_budget.OUTCOME_ABNORMAL)
            except Exception:
                return 'BUDGET_CLOSE_FAILED'
            if (not isinstance(outcome, Mapping)
                    or outcome.get('kind') != kind
                    or outcome.get('outcome') != _budget.OUTCOME_ABNORMAL):
                return 'BUDGET_CLOSE_FAILED'
            try:
                snapshot = ledger.snapshot()
            except Exception:
                return 'BUDGET_UNAVAILABLE'
            outcomes = (snapshot.get('last_outcomes')
                        if isinstance(snapshot, Mapping) else None)
            if (snapshot.get('status') != _budget.LEDGER_ACTIVE
                    or snapshot.get('active_attempt') is not None
                    or not isinstance(outcomes, Mapping)
                    or outcomes.get(kind)
                    != _budget.OUTCOME_ABNORMAL):
                return 'BUDGET_CLOSE_FAILED'
        close_now, code = self._recovery_clock(ledger, now)
        if code is not None:
            return code
        try:
            ledger.cancel_lease(close_now)
            snapshot = ledger.snapshot()
        except Exception:
            return 'BUDGET_CLOSE_FAILED'
        if (not self._ledger_matches_attempt(snapshot, attempt)
                or snapshot.get('status') != _budget.LEDGER_CANCELED
                or snapshot.get('active_attempt') is not None):
            return 'BUDGET_CLOSE_FAILED'
        return None

    def _close_interrupted_lease(self, attempt):
        lease, code = self._read_lease_for_attempt(attempt)
        if code is not None:
            return code
        status = lease.get('status')
        if status in (_policy.LEASE_CANCELED, _policy.LEASE_FINISHED):
            return None
        if status != _policy.LEASE_ACTIVE:
            return 'LEASE_STATE_MISMATCH'
        try:
            closed = self._authority.cancel_lease(attempt['lease_id'])
        except Exception:
            return 'LEASE_CLOSE_FAILED'
        if closed is not True:
            return 'LEASE_CLOSE_FAILED'
        try:
            after = self._authority.get_lease(attempt['lease_id'])
        except Exception:
            return 'LEASE_UNAVAILABLE'
        if (not isinstance(after, Mapping)
                or after.get('lease_id') != attempt.get('lease_id')
                or after.get('plan_digest') != attempt.get('plan_id')
                or after.get('run_id') != attempt.get('run_id')
                or after.get('project_id') != attempt.get('project_id')
                or after.get('status') != _policy.LEASE_CANCELED):
            return 'LEASE_CLOSE_FAILED'
        return None

    def _verify_preserved_accounting(self, attempt):
        lease, code = self._read_lease_for_attempt(attempt)
        if code is not None:
            return code
        if lease.get('status') not in (_policy.LEASE_FINISHED,
                                       _policy.LEASE_CANCELED):
            return 'LEASE_STATE_MISMATCH'
        snapshot, code = self._load_ledger_snapshot()
        if code is not None:
            return code
        if snapshot is not None:
            if not self._ledger_matches_attempt(snapshot, attempt):
                return 'BUDGET_IDENTITY_MISMATCH'
            if (snapshot.get('status') not in (
                    _budget.LEDGER_FINISHED, _budget.LEDGER_CANCELED)
                    or snapshot.get('active_attempt') is not None):
                return 'LEDGER_STATE_MISMATCH'
        return None

    def _verify_settled_accounting(self, job_id, record, attempt,
                                   interrupted):
        snapshot, code = self._load_ledger_snapshot()
        if code is not None:
            return code
        if snapshot is not None:
            if not self._ledger_matches_attempt(snapshot, attempt):
                return 'BUDGET_IDENTITY_MISMATCH'
            if (snapshot.get('status') == _budget.LEDGER_ACTIVE
                    or snapshot.get('active_attempt') is not None):
                return 'BUDGET_SETTLEMENT_PENDING'
            if interrupted:
                phase = attempt.get('phase')
                if (phase not in ('build', 'test')
                        or snapshot.get('status') not in (
                            _budget.LEDGER_FINISHED,
                            _budget.LEDGER_CANCELED)):
                    return 'BUDGET_SETTLEMENT_PENDING'
        lease, code = self._read_lease_for_attempt(attempt)
        if code is not None:
            return code
        if interrupted:
            if lease.get('status') not in (_policy.LEASE_CANCELED,
                                           _policy.LEASE_FINISHED):
                return 'LEASE_SETTLEMENT_PENDING'
        elif lease.get('status') not in (_policy.LEASE_FINISHED,
                                         _policy.LEASE_CANCELED):
            return 'LEASE_SETTLEMENT_PENDING'
        slot, code = self._read_recorded_project_slot(job_id, attempt)
        if code is not None:
            return code
        if slot is not None and slot.get('state') != 'RELEASED':
            return 'PROJECT_SLOT_SETTLEMENT_PENDING'
        return None

    def _release_recovery_project_slot(self, job_id, attempt):
        slot, code = self._read_recorded_project_slot(job_id, attempt)
        if code is not None:
            return code
        if slot is None or slot.get('state') == 'RELEASED':
            return None
        try:
            released = self._authority.release_project_slot(
                slot['project_id'], holder_token=slot['token'],
                generation=slot['generation'])
        except Exception:
            return 'PROJECT_SLOT_RELEASE_FAILED'
        if not isinstance(released, Mapping):
            return 'PROJECT_SLOT_RELEASE_FAILED'
        if (released.get('state') != 'RELEASED'
                or released.get('holder_token') != slot['token']
                or released.get('generation') != slot['generation']
                or released.get('job_id') != job_id
                or released.get('run_id') != attempt.get('run_id')
                or released.get('plan_id') != attempt.get('plan_id')):
            return 'PROJECT_SLOT_RELEASE_FAILED'
        return None

    def _reconstruct_recovered_record(self, job_id, frozen, recipe,
                                      identity, attempt, memory_record):
        """Build the minimal truthful cancelled snapshot from durable data."""
        finding_ids = ()
        if memory_record is not None:
            candidate = getattr(memory_record, 'finding_ids', None)
            if (getattr(memory_record, 'job_id', None) == job_id
                    and getattr(memory_record, 'plan_id', None)
                    == frozen.plan_id
                    and getattr(memory_record, 'run_id', None)
                    == frozen.run_id
                    and getattr(memory_record, 'project_id', None)
                    == frozen.project_id
                    and getattr(memory_record, 'lease_id', None)
                    == attempt.get('lease_id')
                    and isinstance(candidate, (set, frozenset, tuple, list))):
                validated = []
                for item in candidate:
                    if (isinstance(item, str)
                            and _FINDING_ID_RE.fullmatch(item) is not None
                            and item not in validated):
                        validated.append(item)
                finding_ids = tuple(sorted(validated))
        record = _JobRecord(
            job_id=job_id, run_id=frozen.run_id,
            project_id=frozen.project_id, plan_id=frozen.plan_id,
            recipe_id=frozen.recipe_id,
            build_key=identity.get('build_key'),
            test_key=identity.get('test_key'),
            lease_id=attempt.get('lease_id'), finding_ids=finding_ids)
        record.recipe_version = identity.get('recipe_version')
        record.recipe_commands_digest = identity.get(
            'recipe_commands_digest')
        record.status = 'CANCELLED'
        record.code = 'CONTROLLER_INTERRUPTED'
        record.ok = False
        record.executed = False
        record.build = None
        record.test = None
        record.attempts = None
        record.budget = None
        record.gaps = []
        record.terminal = True
        record.workspace_cleanup = 'CLEAN'
        record.attempt_id = attempt.get('attempt_id')
        record.attempt_owner_token = attempt.get('owner_token')
        record.project_slot_token = attempt.get('project_slot_token')
        record.project_slot_generation = attempt.get(
            'project_slot_generation')
        backend_evidenced = attempt.get('backend') == 'docker'
        record.backend = 'docker' if backend_evidenced else None
        simulated_evidenced = (
            backend_evidenced and attempt.get('simulated') is False)
        record.simulated = not simulated_evidenced
        record.synthetic = False
        record.executed_real = bool(
            simulated_evidenced and attempt.get('started') is True)
        return record

    def _finalize_recovered_job(self, job_id, *, now):
        try:
            journal_doc = _journal.read_journal(self._run_dir, job_id)
        except Exception as exc:
            code = _safe_code(getattr(exc, 'code', None),
                              'RECOVERY_JOURNAL_UNAVAILABLE')
            return self._recovery_blocked(job_id, code, reconciled=True)
        if (not isinstance(journal_doc, Mapping)
                or journal_doc.get('schema_version')
                != _journal.JOURNAL_SCHEMA_VERSION):
            return self._recovery_blocked(
                job_id, 'RECOVERY_JOURNAL_UNSUPPORTED', reconciled=True)
        if not self._authority_attempts():
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
        try:
            attempt = self._authority.get_attempt(job_id)
        except Exception:
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
        if not self._valid_reconciled_attempt(attempt, journal_doc, job_id):
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
        try:
            frozen, plan_dict = self._resolve_plan(attempt.get('plan_id'))
        except JobsError as exc:
            return self._recovery_blocked(
                job_id, exc.code, reconciled=True)
        if (frozen.run_id != attempt.get('run_id')
                or frozen.project_id != attempt.get('project_id')
                or frozen.plan_id != attempt.get('plan_id')):
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
        catalog_for_recipe = self._catalog
        if catalog_for_recipe is None and self._approved_tests is not None:
            catalog_for_recipe = self._approved_tests
        try:
            recipe = _recipes.resolve_for_plan(
                plan_dict, catalog=catalog_for_recipe, recipes=self._recipes)
            normalized = self._normalize_context(recipe, None)
            derived_job_id, identity = self._derive_identity(
                frozen, plan_dict, normalized, recipe)
        except JobsError as exc:
            return self._recovery_blocked(
                job_id, exc.code, reconciled=True)
        except Exception:
            return self._recovery_blocked(
                job_id, 'CACHE_KEY_UNAVAILABLE', reconciled=True)
        if derived_job_id != job_id:
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
        try:
            durable = self._read_job_record_from_disk(job_id)
        except JobsError as exc:
            return self._recovery_blocked(
                job_id, exc.code, reconciled=True)
        with self._condition:
            memory_record = self._jobs.get(job_id)
        if durable is not None:
            if not self._durable_record_matches(
                    durable, frozen, identity, attempt):
                return self._recovery_blocked(
                    job_id, 'OWNERSHIP_UNVERIFIED', reconciled=True)
            record = durable
            interrupted = (record.status == 'CANCELLED'
                           and record.code == 'CONTROLLER_INTERRUPTED')
            if (interrupted
                    and record.workspace_cleanup != 'CLEAN'):
                return self._recovery_blocked(
                    job_id, 'WORKSPACE_CLEANUP_PENDING', reconciled=True,
                    workspace_cleanup=record.workspace_cleanup)
            with self._condition:
                self._jobs[job_id] = record
        else:
            record = self._reconstruct_recovered_record(
                job_id, frozen, recipe, identity, attempt, memory_record)
            interrupted = True
        code = self._preflight_recovered_accounting(
            job_id, attempt, journal_doc, interrupted)
        if code is not None:
            return self._recovery_blocked(
                job_id, code, reconciled=True)
        if durable is None:
            try:
                self._persist_record(record)
            except JobsError as exc:
                return self._recovery_blocked(
                    job_id, _safe_code(exc.code, 'JOBS_REGISTRY_UNAVAILABLE'),
                    reconciled=True)
            except Exception:
                return self._recovery_blocked(
                    job_id, 'JOBS_REGISTRY_UNAVAILABLE', reconciled=True)
            with self._condition:
                self._jobs[job_id] = record
                self._condition.notify_all()
        if interrupted:
            code = self._close_interrupted_ledger(
                job_id, attempt, journal_doc, now=now)
            if code is not None:
                return self._recovery_blocked(
                    job_id, code, reconciled=True)
            code = self._close_interrupted_lease(attempt)
            if code is not None:
                return self._recovery_blocked(
                    job_id, code, reconciled=True)
        else:
            code = self._verify_preserved_accounting(attempt)
            if code is not None:
                return self._recovery_blocked(
                    job_id, code, reconciled=True)
        code = self._release_recovery_project_slot(job_id, attempt)
        if code is not None:
            return self._recovery_blocked(
                job_id, code, reconciled=True)
        try:
            _journal.clear_journal(self._run_dir, job_id)
        except Exception:
            return self._recovery_blocked(
                job_id, 'RECOVERY_JOURNAL_UNAVAILABLE', reconciled=True)
        try:
            if os.path.lexists(_journal.journal_path(self._run_dir, job_id)):
                return self._recovery_blocked(
                    job_id, 'RECOVERY_JOURNAL_UNAVAILABLE', reconciled=True)
        except Exception:
            return self._recovery_blocked(
                job_id, 'RECOVERY_JOURNAL_UNAVAILABLE', reconciled=True)
        return self._recovery_result(
            job_id, status=record.status, code=record.code,
            cleanup='CLEAN', reconciled=True, settled=True,
            workspace_cleanup=record.workspace_cleanup or 'CLEAN')

    def _recover_settled_job(self, job_id):
        """Idempotently report an already-settled job without any mutation."""
        if not self._authority_attempts():
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED')
        try:
            attempt = self._authority.get_attempt(job_id)
        except Exception:
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED')
        if not self._valid_reconciled_attempt(attempt, None, job_id):
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED')
        try:
            record = self._read_job_record_from_disk(job_id)
        except JobsError as exc:
            return self._recovery_blocked(job_id, exc.code)
        if record is None:
            return self._recovery_blocked(
                job_id, 'RECOVERY_JOURNAL_MISSING')
        if (not record.terminal
                or record.job_id != job_id
                or record.run_id != attempt.get('run_id')
                or record.project_id != attempt.get('project_id')
                or record.plan_id != attempt.get('plan_id')
                or record.lease_id != attempt.get('lease_id')):
            return self._recovery_blocked(
                job_id, 'OWNERSHIP_UNVERIFIED')
        interrupted = (record.status == 'CANCELLED'
                       and record.code == 'CONTROLLER_INTERRUPTED')
        if (record.workspace_cleanup == 'CLEANUP_PENDING'
                or (interrupted
                    and record.workspace_cleanup != 'CLEAN')):
            return self._recovery_blocked(
                job_id, 'WORKSPACE_CLEANUP_PENDING', reconciled=True,
                workspace_cleanup=record.workspace_cleanup)
        code = self._verify_settled_accounting(
            job_id, record, attempt, interrupted)
        if code is not None:
            return self._recovery_blocked(
                job_id, code, reconciled=True)
        return self._recovery_result(
            job_id, status=record.status, code=record.code,
            cleanup='CLEAN', reconciled=True, settled=True,
            workspace_cleanup=record.workspace_cleanup)

    def recover_and_finalize(self, job_id, *, now=None):
        """Recover one interrupted job and durably cancel its accounting.

        The recovery journal is retained until container/workspace cleanup,
        the terminal CANCELLED/CONTROLLER_INTERRUPTED job record, the exact
        ABNORMAL attempt closure, the CANCELED ledger/lease and the exact
        project slot release have all been committed.  A second call on a
        settled job performs reads only and reports the same terminal state.
        """
        if (not isinstance(job_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None):
            return self._recovery_blocked(
                job_id if isinstance(job_id, str) else None,
                'INVALID_REQUEST')
        if now is not None and (
                type(now) is not int or now < 0 or now > 2 ** 63 - 1):
            return self._recovery_blocked(job_id, 'INVALID_TIME')
        with _job_registry_lock(job_id):
            try:
                journal_doc = _journal.read_journal(self._run_dir, job_id)
            except _journal.ExecutionRecoveryError as exc:
                if getattr(exc, 'code', None) == 'RECOVERY_JOURNAL_MISSING':
                    return self._recover_settled_job(job_id)
                return self._recovery_blocked(
                    job_id,
                    _safe_code(getattr(exc, 'code', None),
                               'RECOVERY_JOURNAL_INVALID'))
            except Exception:
                return self._recovery_blocked(
                    job_id, 'RECOVERY_JOURNAL_INVALID')
            if (not isinstance(journal_doc, Mapping)
                    or journal_doc.get('schema_version')
                    != _journal.JOURNAL_SCHEMA_VERSION):
                return self._recovery_blocked(
                    job_id, 'RECOVERY_JOURNAL_UNSUPPORTED')
            try:
                recovered = self._recover_job(job_id, finalize=True)
            except Exception:
                return self._recovery_blocked(
                    job_id, 'RECOVERY_FAILED')
            if not (isinstance(recovered, Mapping)
                    and recovered.get('cleanup') == 'CLEAN'
                    and recovered.get('reconciled') is True):
                code = (recovered.get('code')
                        if isinstance(recovered, Mapping) else None)
                return self._recovery_blocked(
                    job_id, code or 'RECOVERY_FAILED')
            try:
                return self._finalize_recovered_job(job_id, now=now)
            except Exception:
                return self._recovery_blocked(
                    job_id, 'RECOVERY_SETTLEMENT_FAILED', reconciled=True)

    def _execute_new_job(self, record, frozen, plan_dict, recipe,
                         finding_ids, *, principal, now, mode, gate_request):
        plan_id = frozen.plan_id
        run_id = frozen.run_id
        project_id = frozen.project_id
        recipe_id = frozen.recipe_id
        if not self._project_slot_api():
            self._discard_placeholder(record)
            return self._denial(
                'BLOCKED', 'PROJECT_SLOT_UNAVAILABLE', plan_id=plan_id,
                run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        holder_token = 'slot-' + secrets.token_hex(16)
        try:
            slot = self._authority.acquire_project_slot(
                project_id, holder_token=holder_token, job_id=record.job_id,
                run_id=run_id, plan_id=plan_id)
        except Exception as exc:
            self._discard_placeholder(record)
            code = (getattr(exc, 'code', None)
                    if getattr(exc, 'code', None) == 'PROJECT_SLOT_BUSY'
                    else 'PROJECT_SLOT_UNAVAILABLE')
            return self._denial(
                'BLOCKED', code, plan_id=plan_id, run_id=run_id,
                project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        if (not isinstance(slot, Mapping) or slot.get('state') != 'ACTIVE'
                or type(slot.get('generation')) is not int
                or slot.get('generation') < 1):
            self._discard_placeholder(record)
            return self._denial(
                'BLOCKED', 'PROJECT_SLOT_UNAVAILABLE', plan_id=plan_id,
                run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        with self._condition:
            record.project_slot_token = holder_token
            record.project_slot_generation = slot['generation']
        # Time and ledger high-water are sampled only after the durable project
        # slot is acquired, so waiting for a busy project cannot reuse stale
        # authorization time.
        # 1. Independent approval authority + legacy gate, single-use grant.
        current_now = self._read_clock()
        if current_now is None:
            self._discard_placeholder(record)
            return self._denial(
                'BLOCKED', 'CLOCK_UNAVAILABLE', plan_id=plan_id,
                run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        ledger_path = self._run_dir / 'execution' / 'ledger.json'
        if os.path.lexists(ledger_path):
            try:
                tentative_ledger = _budget.BudgetLedger(
                    self._run_dir, workspace_root=self._workspace_root)
                prior = tentative_ledger.snapshot()
                if prior.get('status') == _budget.LEDGER_ACTIVE:
                    tentative_ledger.remaining(current_now)
                    prior = tentative_ledger.snapshot()
                high_water = prior.get('last_trusted_at')
                if type(high_water) is int and high_water >= 0:
                    current_now = max(current_now, high_water)
            except Exception:
                self._discard_placeholder(record)
                return self._denial(
                    'BLOCKED', 'BUDGET_UNAVAILABLE', plan_id=plan_id,
                    run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                    finding_ids=finding_ids, build_key=record.build_key,
                    test_key=record.test_key)
        lease, status, code = self._authorize(
            plan_dict, _ACTION_BUILD, principal, current_now, mode, gate_request)
        if lease is None:
            self._discard_placeholder(record)
            return self._denial(status, code, plan_id=plan_id, run_id=run_id,
                                project_id=project_id, recipe_id=recipe_id,
                                finding_ids=finding_ids,
                                build_key=record.build_key,
                                test_key=record.test_key)
        lease_id = lease['lease_id']
        record.lease_id = lease_id
        try:
            self._ensure_jobs_dir()
            _journal.write_journal(self._run_dir, record.job_id, state='PREPARING',
                                   plan_id=record.plan_id, lease_id=lease_id)
        except Exception:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial('BLOCKED', 'RECOVERY_JOURNAL_UNAVAILABLE',
                                plan_id=plan_id, run_id=run_id,
                                project_id=project_id, recipe_id=recipe_id,
                                finding_ids=finding_ids)
        actions = lease.get('actions')
        if (not isinstance(actions, (list, tuple))
                or _ACTION_BUILD not in actions or _ACTION_TEST not in actions):
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial(
                'NEED_AUTHORIZATION', 'ACTION_NOT_AUTHORIZED', plan_id=plan_id,
                run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        # 2. Verified source snapshot + approved test regular files.
        snapshot_code, snapshot_path = self._verify_snapshot_and_tests(
            frozen, recipe)
        if snapshot_code is not None:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial('BLOCKED', snapshot_code, plan_id=plan_id,
                                run_id=run_id, project_id=project_id,
                                recipe_id=recipe_id, finding_ids=finding_ids,
                                build_key=record.build_key,
                                test_key=record.test_key)
        # 3. Probe/limits/ledger before any prepare or run side effect.
        probe, status, code = self._probe(self._build_executor, frozen)
        if probe is None:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial(status, code, plan_id=plan_id, run_id=run_id,
                                project_id=project_id, recipe_id=recipe_id,
                                finding_ids=finding_ids,
                                build_key=record.build_key,
                                test_key=record.test_key)
        limits, status, code, gaps = self._resolve_limits(
            frozen, probe['observed'])
        if limits is None:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            denied = self._denial(status, code, plan_id=plan_id, run_id=run_id,
                                  project_id=project_id, recipe_id=recipe_id,
                                  finding_ids=finding_ids,
                                  build_key=record.build_key,
                                  test_key=record.test_key, gaps=gaps)
            return denied
        current_now = self._read_clock()
        if current_now is None:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial(
                'BLOCKED', 'CLOCK_UNAVAILABLE', plan_id=plan_id,
                run_id=run_id, project_id=project_id, recipe_id=recipe_id,
                finding_ids=finding_ids, build_key=record.build_key,
                test_key=record.test_key)
        try:
            ledger = _budget.BudgetLedger.open_lease(
                self._run_dir, workspace_root=self._workspace_root,
                plan=plan_dict, lease=lease, limits=limits, now=current_now)
        except _budget.ExecutionBudgetError as exc:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            budget_code = _safe_code(exc.code, 'BUDGET_BLOCKED')
            # The single per-run Task-3 ledger cannot be rebound to another
            # plan or lease; surface a structured conflict instead of ever
            # attaching a different plan to an existing job result.
            status_value = ('CONFLICT' if budget_code == 'LEDGER_CONFLICT'
                            else 'BLOCKED')
            return self._denial(status_value, budget_code,
                                plan_id=plan_id, run_id=run_id,
                                project_id=project_id, recipe_id=recipe_id,
                                finding_ids=finding_ids,
                                build_key=record.build_key,
                                test_key=record.test_key)
        except Exception:
            self._cancel_lease(lease_id)
            self._discard_placeholder(record)
            return self._denial('BLOCKED', 'BUDGET_UNAVAILABLE', plan_id=plan_id,
                                run_id=run_id, project_id=project_id,
                                recipe_id=recipe_id, finding_ids=finding_ids,
                                build_key=record.build_key,
                                test_key=record.test_key)
        record.ledger = ledger
        with self._condition:
            record.status = 'PREPARING'
        # Controller-owned build workspace shared by every recipe step
        # container of this job (configure, build, ctest).  Created only
        # after authorization, snapshot verification, probe and ledger open.
        if (isinstance(self._build_executor, DockerExecutor)
                or isinstance(self._test_executor, DockerExecutor)):
            try:
                docker_owner = (self._build_executor
                                if isinstance(self._build_executor, DockerExecutor)
                                else self._test_executor)
                workspace_owner = getattr(docker_owner, 'owner_token', None)
                workspace = _workspace.BuildWorkspace.create(
                    self._workspaces_root, job_id=record.job_id,
                    plan_id=plan_id, run_id=run_id,
                    owner_token=workspace_owner,
                    container_uid=getattr(docker_owner, '_uid', None),
                    container_gid=getattr(docker_owner, '_gid', None))
                record.workspace = workspace
            except _workspace.WorkspaceError as exc:
                if not self._ledger_has_active_attempt(ledger):
                    self._cancel_idle_ledger(ledger, self._finish_time(ledger))
                    self._cancel_lease(lease_id)
                self._finalize_record(
                    record, 'BLOCKED',
                    _safe_code(exc.code, 'WORKSPACE_UNAVAILABLE'), False, ledger)
                return self._snapshot(record)
            except Exception:
                if not self._ledger_has_active_attempt(ledger):
                    self._cancel_idle_ledger(ledger, self._finish_time(ledger))
                    self._cancel_lease(lease_id)
                self._finalize_record(
                    record, 'BLOCKED', 'WORKSPACE_UNAVAILABLE', False, ledger)
                return self._snapshot(record)
        # 4. Build phase.
        try:
            _journal.write_journal(self._run_dir, record.job_id, state='BUILDING',
                                   plan_id=plan_id, lease_id=lease_id, phase='build')
        except Exception:
            return self._abort_phase_journal_failure(record, ledger, lease_id)
        phase = self._run_phase(
            record, 'build', self._build_executor, frozen, plan_dict,
            snapshot_path, limits, ledger, lease, lease_id, principal, now,
            mode, gate_request, recipe=recipe, workspace=record.workspace)
        if phase['kind'] != 'success':
            status, code = self._map_build_failure(phase)
            self._finalize_record(record, status, code, False, ledger)
            return self._snapshot(record)
        # Cancellation requested between phases closes without a test.
        with self._condition:
            canceled_between = record.cancel_requested
        if canceled_between:
            finish_now = self._finish_time(ledger)
            self._close_final_ledger_and_lease(
                ledger, lease_id, finish_now, _budget.LEDGER_CANCELED)
            self._finalize_record(record, 'CANCELLED', 'CANCELED', False,
                                  ledger)
            return self._snapshot(record)
        # 5. Test phase; authorization is independently rechecked for the
        # 'test' action on the same active lease by _run_phase.
        try:
            _journal.write_journal(self._run_dir, record.job_id, state='TESTING',
                                   plan_id=plan_id, lease_id=lease_id, phase='test')
        except Exception:
            return self._abort_phase_journal_failure(record, ledger, lease_id)
        phase = self._run_phase(
            record, 'test', self._test_executor, frozen, plan_dict,
            snapshot_path, limits, ledger, lease, lease_id, principal, now,
            mode, gate_request, recipe=recipe, workspace=record.workspace)
        if phase['kind'] == 'success':
            finish_now = self._finish_time(ledger)
            self._close_final_ledger_and_lease(
                ledger, lease_id, finish_now, _budget.LEDGER_FINISHED)
            self._finalize_record(record, 'COMPLETED', None, True, ledger)
            return self._snapshot(record)
        status, code = self._map_test_failure(phase)
        self._finalize_record(record, status, code, False, ledger)
        return self._snapshot(record)

    def _apply_reconciled_phase(self, record, phase, raw):
        existing = getattr(record, phase, None)
        if not isinstance(existing, Mapping):
            return
        updated = copy.deepcopy(dict(existing))
        status = _safe_code(raw.get('status'), 'EXECUTION_FAILED')
        raw_code = raw.get('code')
        code = None if raw_code is None else _safe_code(raw_code, 'EXECUTOR_ERROR')
        outcome = _safe_code(raw.get('outcome'), status)
        raw_outcome_code = raw.get('outcome_code')
        outcome_code = (None if raw_outcome_code is None else
                        _safe_code(raw_outcome_code, 'EXECUTOR_ERROR'))
        exit_code = raw.get('exit_code')
        if type(exit_code) is not int or exit_code < 0:
            exit_code = None
        cleanup = raw.get('cleanup')
        if cleanup not in _CLEANUP_STATES:
            cleanup = 'CLEANUP_PENDING'
        updated.update({
            'status': status, 'code': code, 'outcome': outcome,
            'outcome_code': outcome_code, 'exit_code': exit_code,
            'cleanup': cleanup, 'ok': raw.get('ok') is True,
        })
        if isinstance(raw.get('started'), bool):
            updated['started'] = raw['started']

        def ids(value):
            if not isinstance(value, (list, tuple)):
                return None
            return [item for item in value
                    if isinstance(item, str) and _RESOURCE_ID_RE.fullmatch(item)]

        remaining = ids(raw.get('remaining_resource_ids'))
        if remaining is not None:
            updated['remaining_resource_ids'] = remaining
        resource_ids = ids(raw.get('resource_ids'))
        if resource_ids:
            updated['resource_ids'] = resource_ids
        raw_enforcement = raw.get('enforcement')
        if raw_enforcement == _DOCKER_ENFORCEMENT:
            updated['enforcement'] = _DOCKER_ENFORCEMENT
        elif raw_enforcement is not None:
            updated['enforcement'] = NOT_VERIFIED_ENFORCEMENT
        if isinstance(raw.get('commands'), (list, tuple)):
            updated['commands'] = self._sanitize_commands(raw.get('commands'))
        with self._condition:
            setattr(record, phase, updated)

    def _resolve_terminal_after_reconcile(self, record):
        if record.pending_terminal is not None:
            return tuple(record.pending_terminal)
        if record.status != 'CLEANUP_PENDING':
            return record.status, record.code, bool(record.ok)

        def phase_success(result):
            return (isinstance(result, Mapping)
                    and result.get('status') == 'COMPLETED'
                    and result.get('ok') is True
                    and result.get('cleanup') == 'CLEAN'
                    and not result.get('remaining_resource_ids'))

        test = record.test
        build = record.build
        if isinstance(test, Mapping):
            if phase_success(test):
                return 'COMPLETED', None, True
            status, code = self._map_test_failure(
                {'kind': 'terminal', 'result': test})
            return status, code, False
        if isinstance(build, Mapping):
            if phase_success(build):
                # The build itself succeeded, but its pending container
                # cleanup made the job terminal before the test phase could
                # start.  Do not claim the project test ran.
                return 'EXECUTION_FAILED', 'TEST_NOT_EXECUTED', False
            status, code = self._map_build_failure(
                {'kind': 'terminal', 'result': build})
            return status, code, False
        return 'BLOCKED', record.code or 'CLEANUP_PENDING', False

    def reconcile(self, job_id):
        """Retry owned container cleanup, then safely clean its workspace.

        Only container ids already recorded as owned are delegated to the
        retained executor.  Workspace deletion is attempted only after every
        owned container has been proven removed; otherwise the live workspace
        handle is kept for another retry.
        """
        if not isinstance(job_id, str) or not job_id:
            return self._denial('REJECTED', 'INVALID_REQUEST')
        if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is not None:
            with self._condition:
                present = self._jobs.get(job_id)
            if present is None:
                try:
                    self._load_job_from_disk(job_id)
                except JobsError as exc:
                    return self._denial('BLOCKED', exc.code)
        with _job_registry_lock(job_id):
            with self._condition:
                record = self._jobs.get(job_id)
                if record is None:
                    return self._denial('NOT_FOUND', 'UNKNOWN_JOB')
                if not record.terminal:
                    return self._denial(
                        'BLOCKED', 'JOB_STILL_ACTIVE', plan_id=record.plan_id,
                        run_id=record.run_id, project_id=record.project_id,
                        recipe_id=record.recipe_id,
                        finding_ids=tuple(sorted(record.finding_ids)))
                pending_items = list(
                    getattr(record, 'pending_cleanups', {}).items())
            unresolved = False
            for phase, (executor, prepared_id) in pending_items:
                try:
                    raw = executor.reconcile(prepared_id)
                except Exception:
                    raw = None
                if (isinstance(raw, Mapping)
                        and raw.get('cleanup') == 'CLEAN'
                        and not raw.get('remaining_resource_ids')):
                    self._apply_reconciled_phase(record, phase, raw)
                    with self._condition:
                        record.pending_cleanups.pop(phase, None)
                else:
                    unresolved = True
            with self._condition:
                pending_left = bool(getattr(record, 'pending_cleanups', None))
            if not unresolved and not pending_left:
                self._cleanup_record_workspace(record)
            with self._condition:
                if (not getattr(record, 'pending_cleanups', None)
                        and record.workspace_cleanup != 'CLEANUP_PENDING'):
                    status, code, ok = self._resolve_terminal_after_reconcile(
                        record)
                    record.status = status
                    record.code = code
                    record.ok = bool(ok)
                    record.pending_terminal = None
                else:
                    record.ok = False
                    if record.workspace_cleanup not in (None, 'CLEAN'):
                        record.workspace_cleanup = 'CLEANUP_PENDING'
                state_persisted = False
                try:
                    self._persist_record(record)
                    state_persisted = True
                except JobsError as exc:
                    code_value = _safe_code(exc.code,
                                            'JOBS_REGISTRY_UNAVAILABLE')
                    record.status = 'BLOCKED'
                    record.code = code_value
                    record.ok = False
                    record.gaps.append({
                        'code': code_value,
                        'message': 'reconciled job state could not be persisted',
                    })
                self._condition.notify_all()
            if (state_persisted and record.status in (
                    'COMPLETED', 'BUILD_FAILED', 'EXECUTION_FAILED',
                    'TIMEOUT', 'CANCELLED', 'BLOCKED')
                    and not getattr(record, 'pending_cleanups', None)
                    and record.workspace_cleanup != 'CLEANUP_PENDING'
                    and not self._ledger_has_active_attempt(record.ledger)):
                if self._settle_attempt_authority(record):
                    try:
                        _journal.clear_journal(self._run_dir, record.job_id)
                    except Exception:
                        pass
                    else:
                        self._release_project_slot(record)
            return self._snapshot(record)

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------
    def cancel(self, job_id, *, now=None):
        """Cancel one owned project job; idempotent for terminal jobs.

        Only the executor's owned prepared job id is delegated for cleanup;
        unknown ids issue no executor or authority side effects.  A cancel
        during an active attempt lets the running phase observe the request
        and finalize the ledger/lease once; a cancel between phases closes
        the active ledger/lease without starting the next phase.
        """
        if not isinstance(job_id, str) or not job_id:
            return self._denial('REJECTED', 'INVALID_REQUEST')
        with self._condition:
            record = self._jobs.get(job_id)
            if record is None:
                return self._denial('NOT_FOUND', 'UNKNOWN_JOB')
            if record.terminal:
                return self._snapshot(record)
            record.cancel_requested = True
            executor = record.current_executor
            prepared_id = record.current_prepared_id
            phase = record.current_phase
        if executor is not None and prepared_id is not None:
            try:
                canceled = executor.cancel(prepared_id)
            except Exception:
                canceled = None
            with self._condition:
                record.gaps = [] if isinstance(canceled, Mapping) else list(record.gaps)
        return self._snapshot(record)


__all__ = [
    'ExecutionJobs', 'FindingAssociation', 'Job', 'JobsError',
    'JOB_CONTROLLER_NAME', 'JOBS_SCHEMA_VERSION',
]

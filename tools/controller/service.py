"""Trusted controller-service orchestration for approved task execution.

This is a library boundary for the future controller process; it does not
open network sockets or listen on an endpoint.  ``rtc`` does not import or
wire it (Task 5 ships no CLI execute/cancel command).

The service accepts only a closed request payload ``{"plan_id", "intent"}``.
The caller identity ``principal``, trusted time ``now``, policy ``mode``,
legacy gate request and retry ``lease_id`` are separate trusted-caller
arguments, never fields read from the Agent-supplied request.  The service:

1. resolves the stored immutable Task-1 plan from ``<run>/execution/plans``
   and recomputes its canonical digest (a request cannot inject a plan,
   command, backend, grant, scope or endpoint);
2. asks the independent ``ApprovalAuthority.authorize`` to consume or
   revalidate a scoped lease, including the legacy ``execution_gate`` layer;
3. verifies the read-only source snapshot artifact, approved test catalog
   membership and regular-file presence in that snapshot;
4. probes the executor and requires verified daemon/isolation capabilities;
5. resolves effective finite limits with Task-3 budget rules, clamping to
   daemon-observed CPU/memory for the real Docker adapter and requiring all
   process/temp-disk/log/artifact/step caps;
6. opens/rebinds the cumulative per-run ``BudgetLedger`` under the lease;
7. prepares and runs the frozen executor job, reserves an attempt before
   starting and records its outcome; only recoverable infrastructure failures
   with clean cleanup may retry under the same still-active lease;
8. closes the budget ledger and task lease on every terminal outcome.

All exceptions are mapped to fixed uppercase codes.  Raw runner diagnostics,
authority errors, paths and policy-internal exception text are never echoed.
``SyntheticExecutor`` results stay marked ``synthetic/simulated`` and
``executed`` is false; even the Docker adapter driven by an injected fake
runner reports ``simulated: True`` and ``executed: false``.  Only a real
runner that actually started a container reports ``executed_real: True``.
No real Docker execution is tested or claimed by Task 5.
"""

from __future__ import annotations

import copy
import os
import re
import secrets
from collections.abc import Mapping
from pathlib import Path

import execution_budget as _budget
import execution_plan as _plan
import execution_policy as _policy
import policy as _legacy_policy
import source_snapshot as _snapshot
from tools.controller.docker_backend import DockerExecutor
from tools.controller.executor import (
    ExecutorError, ExecutionPlan, NOT_VERIFIED_ENFORCEMENT, PreparedJob,
    SyntheticExecutor, SYNTHETIC_ENFORCEMENT,
)

RESULT_SCHEMA_VERSION = 1
CONTROLLER_NAME = 'rtc-controller-library'
SUPPORTED_INTENTS = ('build', 'test', 'collect_metrics')
_L1_ACTION_INTENTS = frozenset({
    _policy.ACTION_BUILD, _policy.ACTION_TEST, _policy.ACTION_COLLECT_METRICS,
})
_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]{0,127}\Z')
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_LEASE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_TEST_ID_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
_RESOURCE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
_CLEANUP_STATES = frozenset({'CLEAN', 'CLEANUP_PENDING', 'NOT_APPLICABLE'})
_DOCKER_ENFORCEMENT = 'DOCKER_DAEMON_AND_CONTAINER_CONFIG'


class ControllerError(ValueError):
    """Stable controller configuration/lifecycle error (fixed short message)."""

    def __init__(self, code: str, message: str):
        if (_CODE_RE.fullmatch(code) is None or not isinstance(message, str)
                or not message or len(message) > 200
                or '\n' in message or '\r' in message):
            raise ValueError('invalid ControllerError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _safe_code(value, default):
    if isinstance(value, str) and _CODE_RE.fullmatch(value) is not None:
        return value
    return default


def _strict_positive_int(value):
    return type(value) is int and value > 0


def _valid_test_path(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or value.startswith('/') or '\\' in value
            or any(ord(char) < 0x20 or ord(char) == 0x7f for char in value)):
        return False
    parts = value.split('/')
    return all(part not in ('', '.', '..') for part in parts)


def _validated_test_catalog(value):
    if not isinstance(value, Mapping) or not value:
        raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                              'approved test catalog must be a non-empty mapping')
    result = {}
    for test_id, path in value.items():
        if (not isinstance(test_id, str)
                or _TEST_ID_RE.fullmatch(test_id) is None
                or not _valid_test_path(path)):
            raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                                  'approved test catalog entry is invalid')
        result[test_id] = path
    return result


def _path_arg(value):
    if not isinstance(value, (str, os.PathLike)):
        raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                              'service path configuration is invalid')
    try:
        raw = os.fspath(value)
        if not isinstance(raw, str) or not raw or '\x00' in raw:
            raise ValueError
        return Path(raw)
    except (TypeError, ValueError, OSError):
        raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                              'service path configuration is invalid') from None


class ControllerService:
    """Trusted per-run controller: authority + budget + executor lifecycle."""

    def __init__(self, *, run_dir, workspace_root, authority, executor,
                 approved_tests, admin_max=None, host_capacity=None,
                 user_hard_caps=None, user_seconds=None, budget_config=None,
                 snapshot_root=None, clock=None):
        # Only the exact concrete Docker adapter or the explicit simulation
        # are permitted; no host/shell/custom executor can be injected via a
        # request or configuration mix-up.
        if type(executor) is DockerExecutor or type(executor) is SyntheticExecutor:
            self._executor = executor
        else:
            raise ControllerError('UNTRUSTED_EXECUTOR',
                                  'only the Docker adapter or explicit simulation is permitted')
        for name in ('authorize', 'get_lease', 'cancel_lease', 'finish_lease'):
            if not callable(getattr(authority, name, None)):
                raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                                      'approval authority interface is incomplete')
        self._authority = authority
        self._run_dir = _path_arg(run_dir)
        self._workspace_root = _path_arg(workspace_root)
        self._approved_tests = _validated_test_catalog(approved_tests)
        if not callable(clock):
            raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                                  'a trusted callable clock is required')
        self._clock = clock
        if isinstance(executor, DockerExecutor):
            executor.set_clock(clock)
        try:
            self._admin_max = copy.deepcopy(admin_max)
            self._host_capacity = copy.deepcopy(host_capacity)
            self._user_hard_caps = copy.deepcopy(user_hard_caps)
            self._budget_config = copy.deepcopy(budget_config)
        except Exception:
            raise ControllerError('INVALID_SERVICE_CONFIGURATION',
                                  'budget configuration cannot be copied') from None
        self._user_seconds = user_seconds
        if snapshot_root is None:
            self._snapshot_root = self._run_dir / 'execution' / 'snapshots'
        else:
            self._snapshot_root = _path_arg(snapshot_root)

    # ------------------------------------------------------------------
    # Public read-only properties
    # ------------------------------------------------------------------
    @property
    def executor(self):
        return self._executor

    @property
    def backend(self):
        return self._executor.backend

    def reconcile(self, job_id):
        """Trusted-controller reconciliation; delegates only owned-job cleanup."""
        result = self._executor.reconcile(job_id)
        if (isinstance(result, Mapping)
                and result.get('cleanup') == 'CLEAN'
                and not result.get('remaining_resource_ids')):
            self._release_reconciled_project_slot(job_id)
        return result

    def _release_reconciled_project_slot(self, job_id):
        finder = getattr(self._authority, 'get_project_slot_by_job', None)
        if not callable(finder):
            return False
        try:
            slot = finder(job_id)
        except Exception:
            return False
        if (not isinstance(slot, Mapping) or slot.get('state') != 'ACTIVE'
                or slot.get('job_id') != job_id
                or slot.get('run_id') != self._run_dir.name
                or type(slot.get('generation')) is not int
                or slot.get('generation') < 1
                or not isinstance(slot.get('project_id'), str)
                or not isinstance(slot.get('holder_token'), str)):
            return False
        lease_id = slot.get('lease_id')
        if not isinstance(lease_id, str):
            return False
        try:
            lease = self._authority.get_lease(lease_id)
        except Exception:
            return False
        if (not isinstance(lease, Mapping)
                or lease.get('status') not in ('FINISHED', 'CANCELED')
                or lease.get('lease_id') != lease_id
                or lease.get('project_id') != slot['project_id']
                or lease.get('plan_digest') != slot.get('plan_id')):
            return False
        if not self._ledger_has_no_active_attempt(
                require_binding=True, plan_id=slot.get('plan_id'),
                lease_id=lease_id):
            return False
        try:
            self._authority.release_project_slot(
                slot['project_id'], holder_token=slot['holder_token'],
                generation=slot['generation'])
            return True
        except Exception:
            return False

    def _ledger_has_no_active_attempt(self, *, require_binding=False,
                                      plan_id=None, lease_id=None):
        path = self._run_dir / 'execution' / 'ledger.json'
        if not os.path.lexists(path):
            return not require_binding
        try:
            snapshot = _budget.BudgetLedger.load(
                self._run_dir, workspace_root=self._workspace_root).snapshot()
        except Exception:
            return False
        if require_binding and (
                snapshot.get('run_id') != self._run_dir.name
                or not isinstance(plan_id, str)
                or snapshot.get('plan_digest') != plan_id
                or not isinstance(lease_id, str)
                or snapshot.get('lease_id') != lease_id):
            return False
        return not (snapshot.get('status') == _budget.LEDGER_ACTIVE
                    and snapshot.get('active_attempt') is not None)

    def _service_slot_releasable(self, result):
        if (not isinstance(result, Mapping)
                or result.get('cleanup') == 'CLEANUP_PENDING'
                or result.get('lease_closed') is False):
            return False
        budget = result.get('budget')
        attempt_reserved = (isinstance(budget, Mapping)
                            and budget.get('attempt_number') is not None)
        if (isinstance(budget, Mapping)
                and budget.get('attempt_number') is not None
                and budget.get('finalized') is not True):
            return False
        return self._ledger_has_no_active_attempt(
            require_binding=attempt_reserved,
            plan_id=result.get('plan_id'), lease_id=result.get('lease_id'))

    def cancel(self, job_id):
        """Trusted-controller cancellation; delegates idempotently by owned job id."""
        return self._executor.cancel(job_id)

    # ------------------------------------------------------------------
    # Result construction
    # ------------------------------------------------------------------
    def _base(self, status, code=None, **extra):
        synthetic = bool(self._executor.synthetic)
        if synthetic:
            enforcement = SYNTHETIC_ENFORCEMENT
            simulated = True
        else:
            # Enforcement is only claimed once a job actually reached the
            # verified container lifecycle; pre-probe denials never did.
            enforcement = NOT_VERIFIED_ENFORCEMENT
            simulated = not bool(getattr(self._executor, 'is_real_runner', False))
        result = {
            'schema_version': RESULT_SCHEMA_VERSION,
            'controller': CONTROLLER_NAME,
            'ok': False,
            'status': status,
            'code': code,
            'decision': None,
            'backend': self._executor.backend,
            'synthetic': synthetic,
            'simulated': simulated,
            'enforcement': enforcement,
            'executed': False,
            'executed_real': False,
            'started': False,
            'plan_id': None,
            'intent': None,
            'lease_id': None,
            'job_id': None,
            'outcome': None,
            'exit_code': None,
            'cleanup': 'NOT_APPLICABLE',
            'resource_ids': [],
            'remaining_resource_ids': [],
            'missing': [],
            'gaps': [],
            'retryable': False,
            'lease_closed': None,
            'budget': None,
        }
        result.update(extra)
        return result

    def _deny(self, status, code, **extra):
        return self._base(status, code=_safe_code(code, 'CONTROLLER_ERROR'), **extra)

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
        reading = self._read_clock()
        if reading is not None:
            return reading, True
        if ledger is not None:
            try:
                high_water = ledger.snapshot().get('last_trusted_at')
                if type(high_water) is int and high_water >= 0:
                    return high_water, False
            except Exception:
                pass
        return None, False

    def _effective_now(self, ledger, reading):
        snapshot = ledger.snapshot()
        remaining = 0
        if snapshot.get('status') == _budget.LEDGER_ACTIVE:
            remaining = ledger.remaining(reading)
            snapshot = ledger.snapshot()
        high_water = snapshot.get('last_trusted_at')
        if type(high_water) is int and high_water >= 0:
            return max(reading, high_water), remaining
        return reading, remaining

    def _initial_clock(self):
        reading = self._read_clock()
        if reading is None:
            return None, 'CLOCK_UNAVAILABLE'
        ledger_path = self._run_dir / 'execution' / 'ledger.json'
        if os.path.lexists(ledger_path):
            try:
                tentative = _budget.BudgetLedger(
                    self._run_dir, workspace_root=self._workspace_root)
                prior = tentative.snapshot()
                if prior.get('status') == _budget.LEDGER_ACTIVE:
                    tentative.remaining(reading)
                    prior = tentative.snapshot()
                high_water = prior.get('last_trusted_at')
                if type(high_water) is int and high_water >= 0:
                    reading = max(reading, high_water)
            except Exception:
                return None, 'BUDGET_UNAVAILABLE'
        return reading, None

    def _cancel_lease(self, lease_id):
        if not isinstance(lease_id, str):
            return False
        try:
            return self._authority.cancel_lease(lease_id) is True
        except Exception:
            return False

    @staticmethod
    def _cancel_ledger_idle(ledger, now):
        if ledger is None:
            return False
        try:
            snapshot = ledger.snapshot()
            if snapshot.get('status') != _budget.LEDGER_ACTIVE:
                return True
            if snapshot.get('active_attempt') is not None:
                return False
            ledger.cancel_lease(now)
            return True
        except Exception:
            return False

    @staticmethod
    def _ledger_has_active_attempt(ledger):
        """Conservatively detect another attempt owning the ledger."""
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
        """Whether another attempt is actually permitted by ledger + lease."""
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

    def _abort_before_run(self, reply, lease_id, ledger=None, now=None):
        if self._ledger_has_active_attempt(ledger):
            # A duplicate/overlapping call must never cancel the lease or
            # ledger owned by another in-flight attempt.
            reply['lease_id'] = lease_id if isinstance(lease_id, str) else None
            reply['lease_closed'] = False
            return reply
        if ledger is not None:
            self._cancel_ledger_idle(ledger, self._finish_time(ledger))
        closed = self._cancel_lease(lease_id)
        reply['lease_id'] = lease_id if isinstance(lease_id, str) else None
        reply['lease_closed'] = closed
        return reply

    def _abort_reserved_attempt(self, reply, lease_id, ledger, attempt_kind,
                                reservation, limits, now=None):
        """Finalize our reserved attempt when refusing to invoke the executor."""
        finish_now = self._finish_time(ledger)
        finalized = False
        try:
            ledger.finish_attempt(attempt_kind, finish_now,
                                  outcome=_budget.OUTCOME_ABNORMAL)
            finalized = True
        except Exception:
            finalized = False
        if finalized:
            try:
                snapshot = ledger.snapshot()
                if (isinstance(snapshot, Mapping)
                        and snapshot.get('status') == _budget.LEDGER_ACTIVE):
                    ledger.finish_lease(finish_now, status=_budget.LEDGER_CANCELED)
            except Exception:
                pass
        closed = self._cancel_lease(lease_id)
        reply['lease_id'] = lease_id if isinstance(lease_id, str) else None
        reply['lease_closed'] = closed
        reply['budget'] = {
            'attempt_number': (reservation.get('number')
                               if isinstance(reservation, Mapping)
                               and type(reservation.get('number')) is int else None),
            'retry': (bool(reservation.get('retry'))
                      if isinstance(reservation, Mapping) else False),
            'outcome': _budget.OUTCOME_ABNORMAL,
            'finalized': finalized,
            'limits': limits.as_dict(),
        }
        return reply

    # ------------------------------------------------------------------
    # Plan / snapshot / test verification
    # ------------------------------------------------------------------
    def _resolve_plan(self, plan_id):
        if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
            raise ControllerError('INVALID_REQUEST', 'plan identifier is invalid')
        try:
            path = _plan.plan_path(self._run_dir, plan_id)
            stored = _plan.load_plan(path)
            computed = _plan.plan_id(stored)
            if computed != plan_id:
                raise ControllerError('PLAN_INVALID', 'stored plan digest does not match')
            frozen = ExecutionPlan.from_plan(stored)
        except ControllerError:
            raise
        except Exception as exc:
            code = getattr(exc, 'code', None)
            if code == 'MISSING_MATERIAL':
                raise ControllerError('PLAN_NOT_FOUND', 'stored plan was not found') from None
            raise ControllerError('PLAN_INVALID', 'stored plan is invalid') from None
        if frozen.plan_id != plan_id:
            raise ControllerError('PLAN_INVALID', 'stored plan digest does not match')
        return frozen

    def _snapshot_path(self, plan):
        digest_hex = plan.source_sha256.split(':', 1)[1]
        return self._snapshot_root / digest_hex

    def _verify_snapshot_and_tests(self, plan):
        path = self._snapshot_path(plan)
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
            approved_path = self._approved_tests.get(test_id)
            if approved_path is None:
                return 'TEST_NOT_APPROVED', None
            entry = by_path.get(approved_path)
            if not isinstance(entry, Mapping) or entry.get('type') != 'regular':
                return 'TEST_FILE_NOT_IN_SNAPSHOT', None
        return None, path

    # ------------------------------------------------------------------
    # Execute
    # ------------------------------------------------------------------
    def _project_slot_api(self):
        for name in ('acquire_project_slot', 'release_project_slot',
                     'bind_project_slot'):
            if not callable(getattr(self._authority, name, None)):
                return False
        return True

    def execute(self, request, *, principal, now, mode='auto',
                gate_request=None, lease_id=None):
        """Occupy the project's durable slot around one controller attempt."""
        if (not isinstance(request, Mapping)
                or set(request) != {'plan_id', 'intent'}):
            return self._execute_without_project_slot(
                request, principal=principal, now=now, mode=mode,
                gate_request=gate_request, lease_id=lease_id)
        plan_id = request.get('plan_id')
        intent = request.get('intent')
        if (not isinstance(plan_id, str)
                or re.fullmatch(r'[0-9a-f]{64}', plan_id) is None
                or not isinstance(intent, str)
                or intent not in _L1_ACTION_INTENTS
                or type(lease_id) not in (type(None), str)):
            return self._execute_without_project_slot(
                request, principal=principal, now=now, mode=mode,
                gate_request=gate_request, lease_id=lease_id)
        try:
            plan = self._resolve_plan(plan_id)
        except ControllerError as exc:
            return self._deny('BLOCKED', exc.code,
                              plan_id=plan_id, intent=intent)
        except Exception:
            return self._deny('BLOCKED', 'PLAN_INVALID',
                              plan_id=plan_id, intent=intent)
        if not self._project_slot_api():
            return self._deny('BLOCKED', 'PROJECT_SLOT_UNAVAILABLE',
                              plan_id=plan_id, intent=intent)
        holder_token = 'slot-' + secrets.token_hex(16)
        try:
            slot = self._authority.acquire_project_slot(
                plan.project_id, holder_token=holder_token, job_id=None,
                run_id=plan.run_id, plan_id=plan.plan_id)
        except Exception as exc:
            busy = getattr(exc, 'code', None) == 'PROJECT_SLOT_BUSY'
            code = 'PROJECT_SLOT_BUSY' if busy else 'PROJECT_SLOT_UNAVAILABLE'
            extra = {}
            if busy and lease_id is not None:
                # A duplicate of the exact lease that owns the slot is still
                # refused; stay read-only and report the ledger's active
                # attempt if that is the reason it cannot proceed.
                try:
                    current = self._authority.get_project_slot(plan.project_id)
                    if (isinstance(current, Mapping)
                            and current.get('state') == 'ACTIVE'
                            and current.get('lease_id') == lease_id
                            and current.get('plan_id') == plan.plan_id):
                        snapshot = _budget.BudgetLedger.load(
                            self._run_dir,
                            workspace_root=self._workspace_root).snapshot()
                        if (snapshot.get('status') == _budget.LEDGER_ACTIVE
                                and snapshot.get('active_attempt') is not None):
                            code = 'ATTEMPT_IN_PROGRESS'
                            extra['lease_closed'] = False
                except Exception:
                    pass
            return self._deny('BLOCKED', code, plan_id=plan_id,
                              intent=intent, **extra)
        if (not isinstance(slot, Mapping) or slot.get('state') != 'ACTIVE'
                or type(slot.get('generation')) is not int
                or slot.get('generation') < 1):
            return self._deny('BLOCKED', 'PROJECT_SLOT_UNAVAILABLE',
                              plan_id=plan_id, intent=intent)
        slot_info = {
            'project_id': plan.project_id,
            'holder_token': holder_token,
            'generation': slot['generation'],
        }
        result = self._execute_without_project_slot(
            request, principal=principal, now=now, mode=mode,
            gate_request=gate_request, lease_id=lease_id,
            project_slot=slot_info)
        if self._service_slot_releasable(result):
            try:
                self._authority.release_project_slot(
                    plan.project_id, holder_token=holder_token,
                    generation=slot['generation'])
            except Exception:
                pass
        return result

    def _execute_without_project_slot(self, request, *, principal, now,
                                      mode='auto', gate_request=None,
                                      lease_id=None, project_slot=None):
        """Handle one closed plan-id/intent request from the trusted caller."""
        # Closed request validation: only data fields are plan_id and intent.
        if not isinstance(request, Mapping) or set(request) != {'plan_id', 'intent'}:
            return self._deny('REJECTED', 'INVALID_REQUEST')
        plan_id = request.get('plan_id')
        intent = request.get('intent')
        if (not isinstance(plan_id, str)
                or _PLAN_ID_RE.fullmatch(plan_id) is None
                or not isinstance(intent, str)
                or intent not in _L1_ACTION_INTENTS
                or type(lease_id) not in (type(None), str)):
            return self._deny('REJECTED', 'INVALID_REQUEST')

        # Resolve the stored immutable plan; never trust a caller-supplied plan.
        try:
            plan = self._resolve_plan(plan_id)
        except ControllerError as exc:
            return self._deny('BLOCKED', exc.code, plan_id=plan_id, intent=intent)
        except Exception:
            return self._deny('BLOCKED', 'PLAN_INVALID', plan_id=plan_id, intent=intent)

        current_now, clock_code = self._initial_clock()
        if clock_code is not None:
            return self._deny('BLOCKED', clock_code,
                              plan_id=plan_id, intent=intent)
        # Independent approval authority + legacy execution gate.
        try:
            decision = self._authority.authorize(
                plan.as_plan(), intent, principal, current_now, mode=mode,
                gate_request=gate_request, lease_id=lease_id)
        except Exception:
            return self._deny('BLOCKED', 'APPROVAL_UNAVAILABLE',
                              plan_id=plan_id, intent=intent)
        if not isinstance(decision, Mapping):
            return self._deny('BLOCKED', 'APPROVAL_UNAVAILABLE',
                              plan_id=plan_id, intent=intent)
        verdict = decision.get('decision')
        reason = _safe_code(decision.get('reason'), 'APPROVAL_DENIED')
        if verdict != _legacy_policy.ALLOW:
            if verdict == _policy.NEED_AUTHORIZATION:
                status = 'NEED_AUTHORIZATION'
            elif verdict == _legacy_policy.NO_TEST_AVAILABLE:
                status = 'NO_TEST_AVAILABLE'
            else:
                status = 'BLOCKED'
            return self._deny(status, reason, plan_id=plan_id, intent=intent,
                              decision=verdict if isinstance(verdict, str) else None)
        lease_id = decision.get('lease_id')
        if (not isinstance(lease_id, str)
                or _LEASE_ID_RE.fullmatch(lease_id) is None):
            return self._deny('BLOCKED', 'LEASE_INVALID',
                              plan_id=plan_id, intent=intent)
        try:
            lease = self._authority.get_lease(lease_id)
        except Exception:
            return self._deny('BLOCKED', 'APPROVAL_UNAVAILABLE',
                              plan_id=plan_id, intent=intent, lease_id=lease_id)
        if (not isinstance(lease, Mapping)
                or lease.get('lease_id') != lease_id
                or lease.get('plan_digest') != plan.plan_id
                or lease.get('status') != _policy.LEASE_ACTIVE):
            return self._deny('NEED_AUTHORIZATION', 'LEASE_NOT_ACTIVE',
                              plan_id=plan_id, intent=intent, lease_id=lease_id)

        # Snapshot artifact integrity and approved test entries.
        snapshot_code, snapshot_path = self._verify_snapshot_and_tests(plan)
        if snapshot_code is not None:
            return self._abort_before_run(
                self._deny('BLOCKED', snapshot_code, plan_id=plan_id,
                           intent=intent), lease_id, now=now)

        # Probe only after authorization succeeded (no Docker without approval).
        try:
            probe = self._executor.probe()
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'ENVIRONMENT_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id, now=now)
        if (not isinstance(probe, Mapping) or probe.get('ok') is not True
                or probe.get('status') != 'READY'):
            code = _safe_code(
                probe.get('code') if isinstance(probe, Mapping) else None,
                'ENVIRONMENT_UNAVAILABLE')
            reply = self._deny('BLOCKED', code, plan_id=plan_id, intent=intent)
            return self._abort_before_run(reply, lease_id, now=now)
        if (probe.get('backend') != self._executor.backend
                or probe.get('synthetic') is not bool(self._executor.synthetic)):
            return self._abort_before_run(
                self._deny('BLOCKED', 'ENVIRONMENT_UNVERIFIED',
                           plan_id=plan_id, intent=intent), lease_id, now=now)

        observed = None
        if not self._executor.synthetic:
            capabilities = probe.get('capabilities')
            if (not isinstance(capabilities, Mapping)
                    or capabilities.get('verified') is not True):
                return self._abort_before_run(
                    self._deny('BLOCKED', 'ENVIRONMENT_UNVERIFIED',
                               plan_id=plan_id, intent=intent), lease_id, now=now)
            if (capabilities.get('os') != plan.platform_os
                    or capabilities.get('architecture') != plan.platform_architecture):
                return self._abort_before_run(
                    self._deny('BLOCKED', 'PLATFORM_MISMATCH',
                               plan_id=plan_id, intent=intent), lease_id, now=now)
            observed = capabilities.get('observed_capacity')
            if (not isinstance(observed, Mapping)
                    or not _strict_positive_int(observed.get('cpu_count'))
                    or not _strict_positive_int(observed.get('memory_bytes'))):
                return self._abort_before_run(
                    self._deny('BLOCKED', 'HOST_CAPACITY_UNVERIFIED',
                               plan_id=plan_id, intent=intent), lease_id, now=now)

        # Effective finite limits: tier, user caps, admin policy and verified
        # host capacity, additionally clamped to daemon-observed capacity.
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
            return self._abort_before_run(
                self._deny('BLOCKED', _safe_code(exc.code, 'LIMITS_INVALID'),
                           plan_id=plan_id, intent=intent), lease_id, now=now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'LIMITS_INVALID',
                           plan_id=plan_id, intent=intent), lease_id, now=now)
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
            return self._abort_before_run(
                self._deny('BLOCKED', 'LIMITS_BLOCKED', plan_id=plan_id,
                           intent=intent, gaps=gaps), lease_id, now=now)
        limits = resolved.get('limits')
        if type(limits) is not _budget.Limits:
            return self._abort_before_run(
                self._deny('BLOCKED', 'LIMITS_INVALID',
                           plan_id=plan_id, intent=intent), lease_id, now=now)

        current_now = self._read_clock()
        if current_now is None:
            return self._abort_before_run(
                self._deny('BLOCKED', 'CLOCK_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id, now=now)
        # Cumulative ledger: open/rebind before any prepare or run side effect.
        try:
            ledger = _budget.BudgetLedger.open_lease(
                self._run_dir, workspace_root=self._workspace_root,
                plan=plan.as_plan(), lease=lease, limits=limits, now=current_now)
        except _budget.ExecutionBudgetError as exc:
            return self._abort_before_run(
                self._deny('BLOCKED', _safe_code(exc.code, 'BUDGET_BLOCKED'),
                           plan_id=plan_id, intent=intent), lease_id, now=now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id, now=now)
        try:
            current_now, remaining_now = self._effective_now(
                ledger, current_now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        if remaining_now < 1:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_EXHAUSTED',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)

        # Prepare only the verified frozen plan, snapshot, and resolved limits.
        try:
            prepared = self._executor.prepare(
                plan, snapshot_dir=str(snapshot_path), limits=limits)
        except ExecutorError as exc:
            return self._abort_before_run(
                self._deny('BLOCKED', _safe_code(exc.code, 'PREPARATION_FAILED'),
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'PREPARATION_FAILED',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        if (type(prepared) is not PreparedJob
                or prepared.backend != self._executor.backend
                or prepared.synthetic is not bool(self._executor.synthetic)
                or prepared.plan_id != plan.plan_id):
            return self._abort_before_run(
                self._deny('BLOCKED', 'PREPARATION_FAILED',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        if project_slot is not None:
            try:
                self._authority.bind_project_slot(
                    project_slot['project_id'],
                    holder_token=project_slot['holder_token'],
                    generation=project_slot['generation'],
                    job_id=prepared.job_id, lease_id=lease_id)
            except Exception:
                return self._abort_before_run(
                    self._deny('BLOCKED', 'PROJECT_SLOT_UNAVAILABLE',
                               plan_id=plan_id, intent=intent,
                               lease_id=lease_id), lease_id,
                    ledger=ledger, now=now)

        current_now = self._read_clock()
        if current_now is None:
            return self._abort_before_run(
                self._deny('BLOCKED', 'CLOCK_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        try:
            current_now, remaining_now = self._effective_now(
                ledger, current_now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_UNAVAILABLE',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        if remaining_now < 1:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_EXHAUSTED',
                           plan_id=plan_id, intent=intent), lease_id,
                ledger=ledger, now=now)
        # Reserve the attempt in the cumulative ledger before starting it.
        attempt_kind = 'build' if intent == _policy.ACTION_BUILD else 'test'
        try:
            reservation = ledger.reserve_attempt(attempt_kind, current_now)
        except _budget.ExecutionBudgetError as exc:
            code = _safe_code(exc.code, 'BUDGET_BLOCKED')
            reply = self._deny(
                'BLOCKED', code, plan_id=plan_id, intent=intent,
                job_id=prepared.job_id, lease_id=lease_id)
            if code == 'ATTEMPT_IN_PROGRESS':
                # The active attempt owns the ledger and the lease; a
                # duplicate/overlapping retry must not cancel either.
                reply['lease_closed'] = False
                return reply
            return self._abort_before_run(reply, lease_id, ledger=ledger, now=now)
        except Exception:
            return self._abort_before_run(
                self._deny('BLOCKED', 'BUDGET_UNAVAILABLE',
                           plan_id=plan_id, intent=intent, job_id=prepared.job_id,
                           lease_id=lease_id), lease_id, ledger=ledger, now=now)

        current_now = self._read_clock()
        if current_now is None:
            reply = self._deny(
                'BLOCKED', 'CLOCK_UNAVAILABLE', plan_id=plan_id,
                intent=intent, job_id=prepared.job_id, lease_id=lease_id)
            return self._abort_reserved_attempt(
                reply, lease_id, ledger, attempt_kind, reservation, limits, now)
        try:
            current_now, _remaining_now = self._effective_now(
                ledger, current_now)
        except Exception:
            reply = self._deny(
                'BLOCKED', 'BUDGET_UNAVAILABLE', plan_id=plan_id,
                intent=intent, job_id=prepared.job_id, lease_id=lease_id)
            return self._abort_reserved_attempt(
                reply, lease_id, ledger, attempt_kind, reservation, limits, now)
        # Finite timeout for this single execution step.
        lease_expires = lease.get('expires_at')
        try:
            remaining = ledger.remaining(current_now)
            if type(remaining) is not int:
                raise TypeError('remaining budget must be an integer')
            lease_remaining = (lease_expires - current_now
                               if type(lease_expires) is int
                               and type(current_now) is int else 0)
            timeout = min(remaining, limits.step_timeout_seconds, lease_remaining)
            if type(timeout) is not int:
                raise TypeError('execution timeout must be an integer')
        except Exception:
            reply = self._deny(
                'BLOCKED', 'BUDGET_UNAVAILABLE', plan_id=plan_id,
                intent=intent, job_id=prepared.job_id, lease_id=lease_id)
            return self._abort_reserved_attempt(
                reply, lease_id, ledger, attempt_kind, reservation, limits, now)
        if timeout < 1:
            if remaining < 1:
                code = 'BUDGET_EXHAUSTED'
            elif lease_remaining < 1:
                code = 'LEASE_EXPIRED'
            else:
                code = 'INVALID_TIMEOUT'
            reply = self._deny(
                'BLOCKED', code, plan_id=plan_id, intent=intent,
                job_id=prepared.job_id, lease_id=lease_id)
            return self._abort_reserved_attempt(
                reply, lease_id, ledger, attempt_kind, reservation, limits, now)

        # Run the immutable prepared job; never pass commands or shell strings.
        try:
            if isinstance(self._executor, DockerExecutor):
                raw_run = self._executor.run(
                    prepared, timeout_seconds=timeout,
                    clock_deadline=current_now + timeout,
                    clock_highwater=current_now)
            else:
                raw_run = self._executor.run(
                    prepared, timeout_seconds=timeout)
        except Exception:
            try:
                reconciled = self._executor.reconcile(prepared.job_id)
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

        run_result = self._sanitize_run_result(raw_run, prepared)
        status = run_result['status']
        outcome = run_result['outcome']
        primary_code = run_result['outcome_code']
        cleanup = run_result['cleanup']
        budget_outcome = self._budget_outcome(outcome, primary_code)

        finish_now, finish_sampled = self._finish_reading(ledger)
        finalized = False
        finish_code = None
        try:
            ledger.finish_attempt(attempt_kind, finish_now,
                                  outcome=budget_outcome)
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
            and self._retry_available(ledger, attempt_kind, finish_now))
        retryable = would_retry and finish_sampled
        would_success = (status == 'COMPLETED'
                         and run_result['ok'] is True
                         and cleanup == 'CLEAN'
                         and budget_outcome == _budget.OUTCOME_COMPLETED)
        clock_blocked = bool(
            not finish_sampled and (would_success or would_retry))

        lease_closed = False
        terminal_ledger_code = None
        if retryable:
            # Keep ledger + task lease ACTIVE so a retry under the same lease
            # can consume the budget's recoverable infrastructure retry.
            pass
        else:
            closing_status = (
                _budget.LEDGER_FINISHED
                if (finish_sampled and cleanup == 'CLEAN'
                    and budget_outcome in (_budget.OUTCOME_COMPLETED, 'TEST_FAILED'))
                else _budget.LEDGER_CANCELED)
            if finalized:
                try:
                    ledger_snapshot = ledger.snapshot()
                    if ledger_snapshot.get('status') == _budget.LEDGER_ACTIVE:
                        ledger.finish_lease(finish_now, status=closing_status)
                except _budget.ExecutionBudgetError as exc:
                    terminal_ledger_code = _safe_code(exc.code, 'BUDGET_CLOSE_FAILED')
                except Exception:
                    terminal_ledger_code = 'BUDGET_CLOSE_FAILED'
            try:
                if closing_status == _budget.LEDGER_FINISHED:
                    lease_closed = self._authority.finish_lease(lease_id) is True
                else:
                    lease_closed = self._authority.cancel_lease(lease_id) is True
            except Exception:
                lease_closed = False

        simulated = bool(run_result['simulated'])
        executed_real = bool(run_result['executed_real']) and not simulated
        # ``ok`` describes the represented lifecycle outcome only.  Whether a
        # real container actually ran is reported separately by ``executed``
        # / ``executed_real`` / ``simulated`` / ``synthetic``.
        if clock_blocked:
            status = 'BLOCKED'
            run_result['code'] = 'CLOCK_UNAVAILABLE'
            run_result['ok'] = False
        ok = (finish_sampled and status == 'COMPLETED'
              and run_result['ok'] is True and cleanup == 'CLEAN')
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
        reply = self._base(
            status, code=run_result['code'],
            plan_id=plan_id, intent=intent, lease_id=lease_id,
            job_id=prepared.job_id, outcome=outcome, exit_code=run_result['exit_code'],
            cleanup=cleanup, resource_ids=run_result['resource_ids'],
            remaining_resource_ids=run_result['remaining_resource_ids'],
            missing=run_result['missing'],
            ok=ok, started=run_result['started'], executed=executed_real,
            executed_real=executed_real, simulated=simulated,
            enforcement=run_result['enforcement'],
            retryable=retryable, lease_closed=(None if retryable else lease_closed),
            budget=budget_info,
        )
        if terminal_ledger_code is not None:
            reply['budget']['close_code'] = terminal_ledger_code
        if 'outcome_code' in run_result and run_result['outcome_code'] is not None:
            reply['outcome_code'] = run_result['outcome_code']
        return reply

    def _budget_outcome(self, outcome, primary_code):
        if outcome == 'COMPLETED':
            return _budget.OUTCOME_COMPLETED
        if outcome == 'EXECUTION_FAILED':
            if primary_code == 'WAIT_FAILED':
                return _budget.OUTCOME_INFRASTRUCTURE_ERROR
            return 'TEST_FAILED'
        if outcome in ('CREATE_FAILED', 'START_FAILED'):
            if primary_code != outcome:
                # Cancellation or an unverified/ambiguous start/create result
                # is terminal and must never keep the lease retryable.
                return _budget.OUTCOME_ABNORMAL
            return _budget.OUTCOME_INFRASTRUCTURE_ERROR
        if outcome == 'TIMEOUT':
            return _budget.OUTCOME_TIMED_OUT
        if outcome == 'CANCELED':
            return _budget.OUTCOME_CANCELED
        if outcome == 'BLOCKED':
            return _budget.OUTCOME_POLICY_DENIED
        return _budget.OUTCOME_ABNORMAL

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
            'executed_real': False, 'enforcement': (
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
            'enforcement': enforcement,
        }

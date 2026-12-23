"""Offline contract tests for approved CMake/CTest recipes and shared jobs.

Real Docker, network access, host builds and external targets are **NOT_RUN**.
Every execution boundary below is an in-process fake; approval uses the real
in-memory controller-side ``ApprovalAuthority`` with a fake clock.  The pilot
project source is only copied/read as data and never configured, compiled or
executed by these tests or by the library under test.
"""

import contextlib
import copy
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import controller_client as cc
import execution_budget as eb
import execution_jobs as ej
import execution_plan as ep
import policy
import rtc
import run_store
import source_snapshot as ss
import state as state_module
from tools.controller.approval import ApprovalAuthority, InMemoryApprovalBackend
from tools.controller import docker_backend as db
from tools.controller import executor as ex
from tools.controller import images as im
from tools.controller import recipes

NOW = 1_700_000_000
ISSUED = NOW - 300
EXPIRES = NOW + 600
PRINCIPAL = 'alice'
RUN_ID = '20261219-121212'
GIB = 1024 ** 3
MIB = 1024 ** 2
PROJECT_ID = 'a' * 64
SOURCE_SHA256 = 'sha256:' + '1' * 64
IMAGE_DIGEST = 'sha256:' + '2' * 64
RECIPE_ID = 'ctest-approved-v1'
TEST_ID = 'synthetic_example_test'
TEST_PATH = 'tests/example_test.cpp'
PLATFORM = {'os': 'linux', 'architecture': 'amd64'}
PILOT_PROJECT = ROOT / 'tests' / 'pilot' / 'project'


def profile_limits(name):
    cpu, memory, seconds, build_retries, test_retries = {
        'quick': (2, 4 * GIB, 15 * 60, 1, 1),
        'standard': (4, 8 * GIB, 60 * 60, 2, 2),
        'deep': (8, 16 * GIB, 180 * 60, 3, 3),
    }[name]
    return {
        'cpu_count': cpu,
        'memory_bytes': memory,
        'max_duration_seconds': seconds,
        'build_retries': build_retries,
        'test_retries': test_retries,
    }


def sample_catalog(*, source_sha256=SOURCE_SHA256, image_digest=IMAGE_DIGEST,
                   platform=None, recipe_id=RECIPE_ID, tests=None,
                   profiles=None, run_id=RUN_ID, profile_names=ep.PROFILE_NAMES):
    if tests is None:
        tests = [{'id': TEST_ID, 'path': TEST_PATH}]
    if profiles is None:
        selected = [item['id'] for item in tests]
        profiles = {
            name: {'test_ids': selected,
                   'limits': profile_limits(name)}
            for name in profile_names
        }
    return {
        'schema_version': 1,
        'source_sha256': source_sha256,
        'image_digest': image_digest,
        'platform': dict(PLATFORM if platform is None else platform),
        'recipe_id': recipe_id,
        'tests': tests,
        'profiles': profiles,
    }


def sample_config():
    return {
        'schema_version': 1,
        'policy_version': ep.POLICY_VERSION,
        'catalog': 'catalog.json',
    }


def sample_plan_dict(**overrides):
    plan = {
        'schema_version': 1,
        'project_id': PROJECT_ID,
        'run_id': RUN_ID,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': dict(PLATFORM),
        'recipe_id': RECIPE_ID,
        'test_ids': [TEST_ID],
        'profiles': ['standard'],
        'limits': profile_limits('standard'),
        'policy_version': ep.POLICY_VERSION,
    }
    plan.update(overrides)
    return ep.validate_plan(plan)


class RecipeTests(unittest.TestCase):
    def test_builtin_recipe_is_fixed_immutable_cmake_ctest_for_synthetic_project(self):
        recipe = recipes.get_recipe(RECIPE_ID)
        self.assertIsNotNone(recipe)
        self.assertEqual(recipe.recipe_id, RECIPE_ID)
        self.assertEqual(recipe.project_name, 'rtc_synthetic_example')
        self.assertEqual(recipe.adapter, 'cmake-ctest-v1')
        self.assertEqual(recipe.test_paths, {TEST_ID: TEST_PATH})
        self.assertIn(TEST_ID, recipe.test_ids)
        with self.assertRaises(FrozenInstanceError):
            recipe.project_name = 'other'
        commands = recipe.commands_for('build', [TEST_ID])
        self.assertIsInstance(commands, tuple)
        self.assertGreaterEqual(len(commands), 1)
        for argv in commands:
            self.assertIsInstance(argv, tuple)
            self.assertTrue(argv)
            self.assertTrue(all(isinstance(token, str) and token for token in argv))
        self.assertEqual(commands[0][0], 'cmake')
        build_tokens = [token for argv in commands for token in argv]
        self.assertIn('/src', build_tokens)
        self.assertIn('/work/build', build_tokens)
        test_commands = recipe.commands_for('test', [TEST_ID])
        self.assertEqual(len(test_commands), 1)
        self.assertEqual(test_commands[0][0], 'ctest')
        self.assertIn('^synthetic_example_test$', test_commands[0])
        # A raw string or a shell pipeline is never accepted as a recipe step.
        for command in ('cmake --build /work/build', ('/bin/sh', '-c', 'cmake --build /work/build'),
                        ('cmake', '--build', '/work/build && id'),
                        ('cmake', '--build', '/work/build;id'),
                        ('cmake', '--build', '/work/build\nid')):
            with self.subTest(command=command):
                with self.assertRaises(recipes.RecipeError) as caught:
                    recipes.validate_argv(command)
                self.assertEqual(caught.exception.code, 'INVALID_RECIPE_COMMAND')

    def test_recipe_validation_uses_only_catalog_approved_ids_and_paths(self):
        plan = sample_plan_dict()
        catalog = sample_catalog()
        recipe = recipes.resolve_for_plan(plan, catalog=catalog)
        self.assertEqual(recipe.recipe_id, RECIPE_ID)

        unknown_id = sample_plan_dict(test_ids=['not-approved'])
        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(unknown_id, catalog=catalog)
        self.assertEqual(caught.exception.code, 'TEST_NOT_APPROVED')

        wrong_path_catalog = sample_catalog(
            tests=[{'id': TEST_ID, 'path': 'src/example.cpp'}])
        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(plan, catalog=wrong_path_catalog)
        self.assertIn(caught.exception.code, ('RECIPE_TEST_NOT_IN_CATALOG',
                                               'TEST_PATH_NOT_APPROVED'))

        no_catalog = sample_catalog(tests=[{'id': 'other-test',
                                            'path': 'tests/other_test.cpp'}],
                                    profiles={
                                        name: {'test_ids': ['other-test'],
                                               'limits': profile_limits(name)}
                                        for name in ep.PROFILE_NAMES})
        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(plan, catalog=no_catalog)
        self.assertIn(caught.exception.code, ('TEST_NOT_APPROVED',
                                               'RECIPE_TEST_NOT_IN_CATALOG',
                                               'TEST_PATH_NOT_APPROVED'))

        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(plan, catalog=None)
        self.assertEqual(caught.exception.code, 'NO_APPROVED_TEST_CATALOG')

        unknown_recipe = sample_plan_dict(recipe_id='ctest-unapproved-v9')
        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(unknown_recipe, catalog=catalog)
        self.assertEqual(caught.exception.code, 'NO_APPROVED_RECIPE')

        mismatch = sample_catalog(source_sha256='sha256:' + '9' * 64)
        with self.assertRaises(recipes.RecipeError) as caught:
            recipes.resolve_for_plan(plan, catalog=mismatch)
        self.assertEqual(caught.exception.code, 'CATALOG_MISMATCH')

    def test_recipe_commands_are_fixed_and_never_concatenate_untrusted_text(self):
        recipe = recipes.get_recipe(RECIPE_ID)
        baseline = recipe.commands_for('test', [TEST_ID])
        # Order of approved IDs is canonical and arbitrary text can never be a
        # command token or be interpolated into one.
        self.assertEqual(recipe.commands_for('test', [TEST_ID]), baseline)
        for bad in (['synthetic_example_test;id'], ['$(id)'], ['tests/example_test.cpp']):
            with self.subTest(bad=bad):
                with self.assertRaises(recipes.RecipeError):
                    recipe.commands_for('test', bad)
        with self.assertRaises(recipes.RecipeError):
            recipe.commands_for('shell', [TEST_ID])


def admin_policy(**overrides):
    value = {
        'cpu_count': 16,
        'memory_bytes': 64 * GIB,
        'max_duration_seconds': 4 * 60 * 60,
        'build_retries': 5,
        'test_retries': 5,
        'max_processes': 256,
        'temp_disk_bytes': 20 * GIB,
        'log_bytes': 100 * MIB,
        'artifact_bytes': 500 * MIB,
        'step_timeout_seconds': 10 * 60,
    }
    value.update(overrides)
    return value


def host_capacity(**overrides):
    value = {
        'verified': True,
        'cpu_count': 8,
        'memory_bytes': 32 * GIB,
        'max_processes': 128,
        'temp_disk_bytes': 100 * GIB,
    }
    value.update(overrides)
    return value


def gate_request(mode='auto', **overrides):
    request = {
        'mode': 'AUTO' if str(mode).strip().lower() == 'auto' else 'INTERACTIVE',
        'environment': 'specified_isolated',
        'authorized': str(mode).strip().lower() == 'interactive',
        'isolation_verified': True,
        'test_available': True,
        'service_required': False,
        'service_available': None,
    }
    request.update(overrides)
    return request


def force_rmtree(path):
    path = Path(path)
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    for directory, dirnames, filenames in os.walk(
            path, topdown=False, followlinks=False):
        for name in filenames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        for name in dirnames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o700)
                except OSError:
                    pass
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


class FakeClock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def workspace_capacity_provider(*, limit_bytes=None):
    """Offline trusted-provider stand-in for a shared /work quota."""
    def provider(*, workspace, limits):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               limits.temp_disk_bytes // 4))
        value = (limits.temp_disk_bytes - tmp_bytes
                 if limit_bytes is None else limit_bytes)
        return {
            'verified': True, 'limit_bytes': value,
            'workspace': workspace['path'], 'dev': workspace['dev'],
            'ino': workspace['ino'], 'mount_type': 'bind',
        }
    return provider


DEFAULT_WORKSPACE_CAPACITY = workspace_capacity_provider()


def raw_result(prepared, *, status='COMPLETED', code=None, outcome=None,
               outcome_code=None, exit_code=0, started=True, cleanup='CLEAN',
               ok=None, resource_ids=None, remaining=None, missing=None):
    if ok is None:
        ok = status == 'COMPLETED' and cleanup == 'CLEAN'
    return {
        'backend': 'fake',
        'ok': bool(ok),
        'status': status,
        'code': code,
        'outcome': status if outcome is None else outcome,
        'outcome_code': code if outcome_code is None else outcome_code,
        'exit_code': exit_code,
        'started': bool(started),
        'job_id': prepared.job_id,
        'cleanup': cleanup,
        'resource_ids': list(resource_ids or []),
        'remaining_resource_ids': list(remaining or []),
        'missing': list(missing or []),
        'synthetic': False,
        'simulated': True,
        'executed_real': False,
        'enforcement': 'NOT_VERIFIED',
    }


class FakeExecutor:
    """In-process executor boundary; records calls and executes nothing."""

    synthetic = False
    owner_token = 'owner-fake-0001'

    def __init__(self, role, shared, *, outcomes=None, on_run=None):
        self.role = role
        self.backend = 'fake-' + role
        self.shared = shared
        self.outcomes = list(outcomes) if outcomes is not None else []
        self.on_run = on_run
        self.prepare_count = 0
        self.run_count = 0
        self.cancel_count = 0
        self.probe_count = 0
        self.prepared = {}
        self.canceled_job = None
        self.cancel_calls = []

    def probe(self):
        self.probe_count += 1
        self.shared.events.append((self.role, 'probe'))
        return {
            'ok': True, 'status': 'READY', 'code': None,
            'backend': self.backend, 'synthetic': False, 'simulated': True,
            'executed_real': False, 'enforcement': 'NOT_VERIFIED',
            'capabilities': {
                'verified': True, 'os': 'linux', 'architecture': 'amd64',
                'observed_capacity': {
                    'cpu_count': 8, 'memory_bytes': 32 * GIB,
                },
            },
        }

    def prepare(self, plan, *, snapshot_dir, limits):
        if type(plan) is not ex.ExecutionPlan:
            raise AssertionError('jobs must pass a frozen ExecutionPlan')
        if type(limits) is not eb.Limits:
            raise AssertionError('jobs must pass resolved Limits')
        self.prepare_count += 1
        number = self.shared.next_job_number()
        job_id = 'job-' + format(number, '032x')
        self.shared.events.append(
            (self.role, 'prepare', job_id, plan.plan_id, plan.recipe_id,
             tuple(plan.test_ids)))
        prepared = ex.PreparedJob(
            backend=self.backend, synthetic=False, job_id=job_id,
            plan_id=plan.plan_id, image_digest=plan.image_digest,
            snapshot_dir=str(snapshot_dir), limits=limits,
            owner_token=self.owner_token, container_name='rtc-' + job_id[4:],
            create_argv=('fake',), fixed_command=('/bin/true',))
        self.prepared[job_id] = prepared
        return prepared

    def _outcome(self, prepared):
        if not self.outcomes:
            return raw_result(prepared)
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if callable(outcome):
            outcome = outcome(self, prepared)
        if isinstance(outcome, dict):
            result = dict(outcome)
            result['job_id'] = prepared.job_id
            return result
        if outcome == 'NONZERO_EXIT':
            return raw_result(
                prepared, status='EXECUTION_FAILED', code='NONZERO_EXIT',
                exit_code=2, outcome='EXECUTION_FAILED',
                outcome_code='NONZERO_EXIT')
        if outcome == 'CREATE_FAILED':
            return raw_result(
                prepared, status='CREATE_FAILED', code='CREATE_FAILED',
                outcome='CREATE_FAILED', outcome_code='CREATE_FAILED',
                started=False, cleanup='NOT_APPLICABLE', exit_code=None)
        if outcome == 'START_FAILED':
            return raw_result(
                prepared, status='START_FAILED', code='START_FAILED',
                outcome='START_FAILED', outcome_code='START_FAILED',
                started=False, cleanup='CLEAN', exit_code=None)
        if outcome == 'TIMEOUT':
            return raw_result(
                prepared, status='TIMEOUT', code='TIMEOUT', exit_code=None)
        if outcome == 'CANCELED':
            return raw_result(
                prepared, status='CANCELED', code='CANCELED',
                exit_code=None, started=False)
        if outcome == 'CLEANUP_PENDING':
            return raw_result(
                prepared, status='CLEANUP_PENDING', code='CLEANUP_FAILED',
                outcome='COMPLETED', exit_code=0, cleanup='CLEANUP_PENDING',
                resource_ids=['fake-owned-' + prepared.job_id],
                remaining=['fake-owned-' + prepared.job_id], ok=False)
        if outcome == 'BLOCKED':
            return raw_result(
                prepared, status='BLOCKED', code='ISOLATION_UNVERIFIED',
                exit_code=None, cleanup='CLEAN')
        return raw_result(prepared)

    def run(self, prepared, *, timeout_seconds=None):
        self.run_count += 1
        self.shared.events.append((self.role, 'run', prepared.job_id,
                                   timeout_seconds))
        if self.on_run is not None:
            self.on_run(self, prepared)
        if self.canceled_job == prepared.job_id:
            return raw_result(
                prepared, status='CANCELED', code='CANCELED',
                exit_code=None, started=False)
        return self._outcome(prepared)

    def cancel(self, job_id):
        self.cancel_count += 1
        self.cancel_calls.append(job_id)
        self.shared.events.append((self.role, 'cancel', job_id))
        self.canceled_job = job_id
        return {
            'ok': True, 'status': 'CANCELED', 'code': 'CANCELED',
            'outcome': 'CANCELED', 'outcome_code': 'CANCELED', 'job_id': job_id,
            'cleanup': 'CLEAN', 'resource_ids': [], 'remaining_resource_ids': [],
            'synthetic': False, 'simulated': True, 'executed_real': False,
        }

    def reconcile(self, job_id):
        self.shared.events.append((self.role, 'reconcile', job_id))
        return {
            'ok': True, 'status': 'COMPLETED', 'code': None,
            'outcome': 'COMPLETED', 'outcome_code': None, 'job_id': job_id,
            'cleanup': 'CLEAN', 'resource_ids': [], 'remaining_resource_ids': [],
            'synthetic': False, 'simulated': True, 'executed_real': False,
            'reconciled': True,
        }


class FakeShared:
    def __init__(self):
        self.events = []
        self._job_counter = 0

    def next_job_number(self):
        self._job_counter += 1
        return self._job_counter


class RunHarness:
    """One isolated fake-controller run backed by a temporary run directory."""

    def __init__(self, testcase, *, run_id=RUN_ID, profile='standard',
                 project=None, source_files=None, issue=True,
                 actions=('build', 'test'), plan_overrides=None,
                 catalog_overrides=None, publish_snapshot=True,
                 write_run_files=True, findings=('FIND-001', 'FIND-002')):
        self.testcase = testcase
        self.root = testcase.root
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir(exist_ok=True)
        if project is None:
            project = testcase.project
        self.project = Path(project)
        self.run_id = run_id
        self.run_dir = self.workspace / 'runs' / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        execution = self.run_dir / 'execution'
        execution.mkdir(exist_ok=True, mode=0o700)
        os.chmod(execution, 0o700)
        self.snapshot_root = execution / 'snapshots'
        if write_run_files:
            run_state = state_module.new_state(run_id=self.run_id)
            for finding_id in findings:
                state_module.add_finding(run_state, finding_id)
            state_module.save(self.run_dir / 'state.json', run_state)
        snapshot = ss.create_snapshot(self.project, workspace_root=self.workspace)
        self.source_sha256 = snapshot['source_sha256']
        self.snapshot_dir = self.snapshot_root / self.source_sha256.split(':', 1)[1]
        if publish_snapshot:
            ss.persist_snapshot(
                self.project, snapshot, self.snapshot_dir,
                workspace_root=self.workspace)
        self.project_id = run_store.project_digest(self.project)
        catalog_kwargs = {
            'source_sha256': self.source_sha256,
            'image_digest': IMAGE_DIGEST,
            'platform': dict(PLATFORM),
            'recipe_id': RECIPE_ID,
        }
        if catalog_overrides:
            catalog_kwargs.update(catalog_overrides)
        self.catalog = sample_catalog(**catalog_kwargs)
        self.config = sample_config()
        if write_run_files:
            (execution / 'config.json').write_text(
                json.dumps(self.config), encoding='utf-8')
            (execution / 'config.json').chmod(0o600)
            (execution / self.config['catalog']).write_text(
                json.dumps(self.catalog), encoding='utf-8')
            (execution / self.config['catalog']).chmod(0o600)
        plan = ep.build_plan(
            self.catalog, self.config, profile=profile,
            project_id=self.project_id, run_id=self.run_id)
        if plan_overrides:
            merged = dict(plan)
            merged.update(plan_overrides)
            plan = ep.validate_plan(merged)
        self.plan = plan
        self.plan_id = ep.plan_id(plan)
        self.plan_path = execution / 'plans'
        ep.persist_plan(self.run_dir, plan)
        self.authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        self.clock = FakeClock(NOW)
        self.shared = FakeShared()
        self.build_fake = FakeExecutor('build', self.shared)
        self.test_fake = FakeExecutor('test', self.shared)
        if issue:
            self.issue(actions=actions)

    def issue(self, *, actions=('build', 'test'), principal=PRINCIPAL,
              issued_at=ISSUED, expires_at=EXPIRES, plan=None):
        return self.authority.issue_grant(
            self.plan if plan is None else plan, principal=principal,
            actions=list(actions), issued_at=issued_at, expires_at=expires_at,
            grant_id='gr-' + os.urandom(16).hex())

    def jobs(self, **overrides):
        options = {
            'run_dir': self.run_dir,
            'workspace_root': self.workspace,
            'authority': self.authority,
            'build_executor': self.build_fake,
            'test_executor': self.test_fake,
            'catalog': self.catalog,
            'admin_max': admin_policy(),
            'host_capacity': host_capacity(),
            'clock': self.clock,
            'workspace_capacity': DEFAULT_WORKSPACE_CAPACITY,
        }
        options.update(overrides)
        return ej.ExecutionJobs(**options)

    def submit(self, manager, finding_ids=('FIND-001',), *, mode='auto',
               gate=None, now=NOW, principal=PRINCIPAL, context=None,
               plan_id=None):
        if gate is None:
            gate = gate_request(mode)
        return manager.submit(
            self.plan_id if plan_id is None else plan_id, finding_ids,
            principal=principal, now=now, mode=mode, gate_request=gate,
            context=context)

    @property
    def ledger_path(self):
        return self.run_dir / 'execution' / 'ledger.json'


class JobsTestBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(force_rmtree, Path(self.temp.name))
        self.root = Path(self.temp.name).resolve()
        self.project = self.root / 'project'
        shutil.copytree(PILOT_PROJECT, self.project)

    def run_harness(self, **kwargs):
        return RunHarness(self, **kwargs)


class ExecutionJobsTests(JobsTestBase):
    def test_authorized_single_finding_runs_build_then_test_in_controller(self):
        run = self.run_harness()
        manager = run.jobs()
        job = run.submit(manager)
        self.assertEqual(job.status, 'COMPLETED')
        self.assertTrue(job.ok)
        self.assertFalse(job.executed)  # fake executor is simulated, never real
        self.assertEqual(job.plan_id, run.plan_id)
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 1)
        self.assertEqual(run.test_fake.run_count, 1)
        phases = [(role, action) for role, action, *_rest in run.shared.events]
        self.assertIn(('build', 'prepare'), phases)
        self.assertIn(('build', 'run'), phases)
        self.assertIn(('test', 'prepare'), phases)
        self.assertIn(('test', 'run'), phases)
        self.assertLess(phases.index(('build', 'run')),
                        phases.index(('test', 'prepare')))
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'FINISHED')
        lease = run.authority.get_lease(job.lease_id)
        self.assertEqual(lease['actions'], ['build', 'test'])
        # The executor received only the frozen immutable plan, not raw argv.
        prep_events = [event for event in run.shared.events
                       if event[1] == 'prepare']
        self.assertEqual({event[2].split('-')[0] for event in prep_events},
                         {'job'})
        self.assertEqual(prep_events[0][3], run.plan_id)
        self.assertEqual(prep_events[0][4], RECIPE_ID)
        self.assertEqual(prep_events[0][5], (TEST_ID,))

    def test_missing_approval_returns_need_authorization_and_runs_nothing(self):
        run = self.run_harness(issue=False)
        manager = run.jobs()
        job = run.submit(manager)
        self.assertFalse(job.ok)
        self.assertEqual(job.status, 'NEED_AUTHORIZATION')
        self.assertEqual(job.code, 'GRANT_REQUIRED')
        self.assertFalse(job.executed)
        self.assertEqual(run.build_fake.prepare_count, 0)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(run.shared.events, [])
        self.assertFalse(os.path.lexists(run.ledger_path))

    def test_two_findings_share_one_build_and_test_with_independent_associations(self):
        run = self.run_harness()
        manager = run.jobs()
        first = run.submit(manager, finding_ids=('FIND-001',))
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(first.job_id, second.job_id)
        self.assertEqual(first.status, 'COMPLETED')
        self.assertEqual(second.status, 'COMPLETED')
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))
        self.assertEqual((run.build_fake.prepare_count,
                          run.test_fake.prepare_count), (1, 1))
        job = manager.get(first.job_id)
        self.assertEqual(set(job.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(job.associations), 2)
        by_finding = {item.finding_id: item for item in job.associations}
        self.assertEqual(set(by_finding), {'FIND-001', 'FIND-002'})
        self.assertNotEqual(by_finding['FIND-001'].association_id,
                            by_finding['FIND-002'].association_id)
        for finding_id, association in by_finding.items():
            self.assertEqual(association.finding_id, finding_id)
            self.assertEqual(association.job_id, job.job_id)
            self.assertEqual(association.plan_id, run.plan_id)
            self.assertEqual(association.status, 'COMPLETED')
            self.assertEqual(association.build_key, job.build_key)
            self.assertEqual(association.test_key, job.test_key)
            payload = association.as_dict()
            for forbidden in ('verdict', 'dynamic_verdict', 'final_verdict',
                              'verdict_status', 'finding_verdict'):
                self.assertNotIn(forbidden, payload)
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        # A repeated request for the same Finding is idempotent.
        repeated = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(repeated.job_id, first.job_id)
        self.assertEqual(len(repeated.associations), 2)
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))
        # One project job response never carries a Finding verdict either.
        dumped = json.dumps(job.as_dict())
        self.assertNotIn('final_verdict', dumped)
        self.assertNotIn('dynamic_verdict', dumped)
        # Only one grant was consumed for the whole shared project job.
        lease = run.authority.get_lease(job.lease_id)
        self.assertEqual(lease['status'], 'FINISHED')

    def test_build_failure_runs_zero_tests_and_is_shared_by_both_findings(self):
        run = self.run_harness()
        run.build_fake.outcomes = ['NONZERO_EXIT']
        manager = run.jobs()
        first = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'BUILD_FAILED')
        self.assertEqual(first.code, 'BUILD_FAILED')
        self.assertFalse(first.ok)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(run.test_fake.probe_count, 0)
        self.assertEqual(first.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertIsNotNone(first.build)
        self.assertEqual(first.build['status'], 'EXECUTION_FAILED')
        self.assertEqual(first.build['exit_code'], 2)
        self.assertIsNone(first.test)
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, first.job_id)
        self.assertEqual(second.status, 'BUILD_FAILED')
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        job = manager.get(first.job_id)
        self.assertEqual(set(job.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(job.associations), 2)
        for association in job.associations:
            self.assertEqual(association.status, 'BUILD_FAILED')
            self.assertEqual(association.test_status, None)
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'FINISHED')

    def test_changed_source_config_or_profile_invalidates_the_shared_job(self):
        run = self.run_harness()
        manager = run.jobs()
        first = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED')
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))
        baseline_id = manager.job_id_for(run.plan_id)
        self.assertEqual(baseline_id, first.job_id)

        # Caller-supplied cache context overrides are no longer trusted: the
        # recipe's fixed Release/Ninja commands are what actually execute, so
        # a Debug configuration override is denied rather than silently
        # producing a cache identity that does not match execution.
        debug_context = {
            'build_config': {'generator': 'Ninja', 'configuration': 'Debug'},
        }
        self.assertIsNone(manager.job_id_for(run.plan_id, context=debug_context))
        blocked_other = run.submit(manager, finding_ids=('FIND-002',),
                                   context=debug_context)
        self.assertIsNone(blocked_other.job_id)
        self.assertEqual(blocked_other.status, 'BLOCKED')
        self.assertEqual(blocked_other.code, 'INVALID_CACHE_CONTEXT')
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))

        # Different source snapshot and different selected profile each
        # derive a different identity in the same run.
        changed_source = dict(run.plan)
        changed_source['source_sha256'] = 'sha256:' + '7' * 64
        changed_source = ep.validate_plan(changed_source)
        ep.persist_plan(run.run_dir, changed_source)
        self.assertNotEqual(
            manager.job_id_for(ep.plan_id(changed_source)), baseline_id)
        for changed_plan in [dict(run.plan, profiles=['quick'],
                                  limits=profile_limits('quick'))]:
            validated = ep.validate_plan(changed_plan)
            ep.persist_plan(run.run_dir, validated)
            self.assertNotEqual(
                manager.job_id_for(ep.plan_id(validated)), baseline_id)

        # In a fresh run with the altered source/config/profile the new job
        # actually executes fresh rather than reusing the first job result.
        changed_project = self.root / 'project-changed'
        shutil.copytree(PILOT_PROJECT, changed_project)
        source_file = changed_project / 'src' / 'example.cpp'
        source_file.write_text(
            source_file.read_text(encoding='utf-8') + '\n// changed source\n',
            encoding='utf-8')
        changed_run = self.run_harness(
            run_id='20261219-131313', project=changed_project)
        changed_manager = changed_run.jobs()
        changed_job = changed_run.submit(changed_manager)
        self.assertNotEqual(changed_job.job_id, first.job_id)
        self.assertEqual(changed_job.status, 'COMPLETED')
        self.assertNotEqual(changed_job.build_key, first.build_key)
        self.assertNotEqual(changed_job.test_key, first.test_key)
        self.assertEqual((changed_run.build_fake.run_count,
                          changed_run.test_fake.run_count), (1, 1))

        quick_run = self.run_harness(
            run_id='20261219-131314', profile='quick')
        quick_manager = quick_run.jobs()
        quick_job = quick_run.submit(quick_manager)
        self.assertEqual(quick_job.status, 'COMPLETED')
        self.assertNotEqual(quick_job.job_id, first.job_id)
        self.assertNotEqual(quick_job.test_key, first.test_key)
        self.assertEqual((quick_run.build_fake.run_count,
                          quick_run.test_fake.run_count), (1, 1))

    def test_cross_run_never_hits_previous_job_result_even_when_keys_match(self):
        first_run = self.run_harness(run_id='20261219-141414')
        first_manager = first_run.jobs()
        first_job = first_run.submit(first_manager)
        self.assertEqual(first_job.status, 'COMPLETED')
        second_run = self.run_harness(
            run_id='20261219-141415', project=first_run.project)
        second_manager = second_run.jobs()
        second_job = second_run.submit(second_manager)
        self.assertEqual(second_job.status, 'COMPLETED')
        self.assertNotEqual(second_job.job_id, first_job.job_id)
        self.assertNotEqual(second_job.plan_id, first_job.plan_id)
        # Only trusted image/build/test identities are shared concepts; the
        # run-scoped job result is never fetched from another run.
        self.assertEqual(second_job.build_key, first_job.build_key)
        self.assertEqual(second_job.test_key, first_job.test_key)
        self.assertEqual((first_run.build_fake.run_count,
                          first_run.test_fake.run_count), (1, 1))
        self.assertEqual((second_run.build_fake.run_count,
                          second_run.test_fake.run_count), (1, 1))
        self.assertIsNone(first_manager.get(second_job.job_id))
        self.assertIsNone(second_manager.get(first_job.job_id))

    def test_unavailable_or_unapproved_recipe_returns_no_test_available_without_execute(self):
        unknown_run = self.run_harness(
            catalog_overrides={'recipe_id': 'ctest-unapproved-v9'})
        unknown_manager = unknown_run.jobs()
        denied = unknown_run.submit(unknown_manager)
        self.assertEqual(denied.status, 'NO_TEST_AVAILABLE')
        self.assertEqual(denied.code, 'NO_APPROVED_RECIPE')
        self.assertIsNone(denied.job_id)
        self.assertFalse(denied.ok)
        self.assertFalse(denied.executed)
        self.assertTrue(denied.gaps)
        self.assertEqual(denied.gaps[0]['code'], 'NO_APPROVED_RECIPE')
        self.assertEqual(unknown_run.shared.events, [])
        self.assertEqual((unknown_run.build_fake.run_count,
                          unknown_run.test_fake.run_count), (0, 0))
        self.assertFalse(os.path.lexists(unknown_run.ledger_path))

        base_run = self.run_harness(run_id='20261219-151515')
        no_catalog_manager = base_run.jobs(catalog=None,
                                          approved_tests=None)
        denied_catalog = base_run.submit(no_catalog_manager)
        self.assertEqual(denied_catalog.status, 'NO_TEST_AVAILABLE')
        self.assertEqual(denied_catalog.code, 'NO_APPROVED_TEST_CATALOG')
        self.assertEqual(base_run.shared.events, [])
        self.assertFalse(os.path.lexists(base_run.ledger_path))

        wrong_approved_manager = base_run.jobs(
            catalog=None, approved_tests={TEST_ID: 'src/example.cpp'})
        denied_path = base_run.submit(wrong_approved_manager)
        self.assertEqual(denied_path.status, 'NO_TEST_AVAILABLE')
        self.assertEqual(denied_path.code, 'TEST_PATH_NOT_APPROVED')
        self.assertEqual(base_run.shared.events, [])
        self.assertFalse(os.path.lexists(base_run.ledger_path))

        wrong_catalog_run = self.run_harness(
            run_id='20261219-151516',
            catalog_overrides={'tests': [{'id': TEST_ID,
                                          'path': 'src/example.cpp'}]})
        denied_catalog_path = wrong_catalog_run.submit(
            wrong_catalog_run.jobs())
        self.assertEqual(denied_catalog_path.status, 'NO_TEST_AVAILABLE')
        self.assertIn(denied_catalog_path.code,
                      ('RECIPE_TEST_NOT_IN_CATALOG', 'TEST_PATH_NOT_APPROVED'))
        self.assertEqual(wrong_catalog_run.shared.events, [])
        self.assertFalse(os.path.lexists(wrong_catalog_run.ledger_path))

    def test_build_infrastructure_failure_retries_once_on_the_same_ledger(self):
        run = self.run_harness()
        run.build_fake.outcomes = ['CREATE_FAILED', 'COMPLETED']
        manager = run.jobs()
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'COMPLETED')
        self.assertTrue(job.ok)
        self.assertEqual((run.build_fake.prepare_count,
                          run.build_fake.run_count), (2, 2))
        self.assertEqual((run.test_fake.prepare_count,
                          run.test_fake.run_count), (1, 1))
        self.assertEqual(job.attempts, {'total': 3, 'build': 2, 'test': 1})
        self.assertEqual(job.budget['retries'], {'build': 1, 'test': 0})
        self.assertEqual(job.build['budget']['attempt_number'], 2)
        self.assertTrue(job.build['budget']['retry'])
        self.assertEqual(job.build['budget']['outcome'], 'COMPLETED')
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'FINISHED')
        events = [(role, action) for role, action, *_rest in run.shared.events]
        build_runs = [index for index, item in enumerate(events)
                      if item == ('build', 'run')]
        self.assertEqual(len(build_runs), 2)
        self.assertLess(build_runs[1], events.index(('test', 'prepare')))
        # A second Finding attaches to the completed retried result.
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, job.job_id)
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (2, 1))
        self.assertEqual(set(manager.get(job.job_id).finding_ids),
                         {'FIND-001', 'FIND-002'})

    def test_test_infrastructure_failure_retries_once_on_the_same_ledger(self):
        run = self.run_harness()
        run.test_fake.outcomes = ['CREATE_FAILED', 'COMPLETED']
        manager = run.jobs()
        job = run.submit(manager)
        self.assertEqual(job.status, 'COMPLETED')
        self.assertTrue(job.ok)
        self.assertEqual((run.build_fake.prepare_count,
                          run.build_fake.run_count), (1, 1))
        self.assertEqual((run.test_fake.prepare_count,
                          run.test_fake.run_count), (2, 2))
        self.assertEqual(job.attempts, {'total': 3, 'build': 1, 'test': 2})
        self.assertEqual(job.budget['retries'], {'build': 0, 'test': 1})
        self.assertEqual(job.test['budget']['attempt_number'], 2)
        self.assertTrue(job.test['budget']['retry'])
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'FINISHED')

    def test_infrastructure_retries_exhaust_deterministically_without_running_tests(self):
        run = self.run_harness(profile='quick')  # one build retry allowed
        run.build_fake.outcomes = ['CREATE_FAILED']
        manager = run.jobs()
        job = run.submit(manager)
        self.assertEqual(job.status, 'EXECUTION_FAILED')
        self.assertEqual(job.code, 'CREATE_FAILED')
        self.assertFalse(job.ok)
        self.assertEqual((run.build_fake.prepare_count,
                          run.build_fake.run_count), (2, 2))
        self.assertEqual((run.test_fake.prepare_count,
                          run.test_fake.run_count), (0, 0))
        self.assertEqual(job.attempts, {'total': 2, 'build': 2, 'test': 0})
        self.assertEqual(job.budget['retries'], {'build': 1, 'test': 0})
        self.assertEqual(job.budget['status'], 'CANCELED')
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'CANCELED')

    def test_test_assertion_failure_is_terminal_and_not_retried(self):
        run = self.run_harness()
        run.test_fake.outcomes = ['NONZERO_EXIT']
        manager = run.jobs()
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'EXECUTION_FAILED')
        self.assertEqual(job.code, 'NONZERO_EXIT')
        self.assertFalse(job.ok)
        self.assertEqual((run.test_fake.prepare_count,
                          run.test_fake.run_count), (1, 1))
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        self.assertEqual(job.budget['retries'], {'build': 0, 'test': 0})
        self.assertEqual(job.test['exit_code'], 2)
        self.assertEqual(job.test['status'], 'EXECUTION_FAILED')
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'FINISHED')
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, job.job_id)
        self.assertEqual(second.status, 'EXECUTION_FAILED')
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))

    def test_timeout_and_isolation_block_are_terminal_status_mappings(self):
        timeout_run = self.run_harness(run_id='20261220-101010')
        timeout_run.test_fake.outcomes = ['TIMEOUT']
        timeout_job = timeout_run.submit(timeout_run.jobs())
        self.assertEqual(timeout_job.status, 'TIMEOUT')
        self.assertEqual(timeout_job.code, 'TIMEOUT')
        self.assertFalse(timeout_job.ok)
        self.assertEqual(timeout_run.test_fake.run_count, 1)
        self.assertEqual(timeout_job.budget['retries'], {'build': 0, 'test': 0})
        self.assertEqual(
            timeout_run.authority.get_lease(timeout_job.lease_id)['status'],
            'CANCELED')

        blocked_run = self.run_harness(run_id='20261220-101011')
        blocked_run.test_fake.outcomes = ['BLOCKED']
        blocked_job = blocked_run.submit(blocked_run.jobs())
        self.assertEqual(blocked_job.status, 'BLOCKED')
        self.assertEqual(blocked_job.code, 'ISOLATION_UNVERIFIED')
        self.assertFalse(blocked_job.ok)
        self.assertEqual(blocked_run.test_fake.run_count, 1)
        self.assertEqual(
            blocked_run.authority.get_lease(blocked_job.lease_id)['status'],
            'CANCELED')
        self.assertEqual(blocked_job.budget['retries'],
                         {'build': 0, 'test': 0})

        cleanup_run = self.run_harness(run_id='20261220-101012')
        cleanup_run.build_fake.outcomes = ['CLEANUP_PENDING']
        cleanup_job = cleanup_run.submit(cleanup_run.jobs())
        self.assertEqual(cleanup_job.status, 'CLEANUP_PENDING')
        self.assertEqual(cleanup_job.code, 'CLEANUP_FAILED')
        self.assertEqual(cleanup_run.test_fake.run_count, 0)
        self.assertEqual(cleanup_job.attempts,
                         {'total': 1, 'build': 1, 'test': 0})

    def test_grant_without_test_action_is_denied_before_execution(self):
        run = self.run_harness(actions=('build',))
        manager = run.jobs()
        job = run.submit(manager)
        self.assertEqual(job.status, 'NEED_AUTHORIZATION')
        self.assertEqual(job.code, 'ACTION_NOT_AUTHORIZED')
        self.assertFalse(job.ok)
        self.assertEqual(run.shared.events, [])
        self.assertFalse(os.path.lexists(run.ledger_path))

    def test_invalid_requests_and_unknown_cancel_are_structured_no_side_effect(self):
        run = self.run_harness()
        manager = run.jobs()
        for finding_ids in ([], ['../FIND-001'], ['FIND 001'], 'FIND-001',
                            [42]):
            with self.subTest(finding_ids=finding_ids):
                job = run.submit(manager, finding_ids=finding_ids)
                self.assertEqual(job.status, 'REJECTED')
                self.assertEqual(job.code, 'INVALID_REQUEST')
                self.assertIsNone(job.job_id)
        invalid_plan = manager.submit(
            'not-a-plan', ['FIND-001'], principal=PRINCIPAL, now=NOW,
            mode='auto', gate_request=gate_request())
        self.assertEqual(invalid_plan.status, 'BLOCKED')
        self.assertEqual(invalid_plan.code, 'INVALID_REQUEST')
        bad_context = run.submit(manager, context={'command': 'id'})
        self.assertEqual(bad_context.status, 'BLOCKED')
        self.assertEqual(bad_context.code, 'INVALID_CACHE_CONTEXT')
        self.assertEqual(run.shared.events, [])
        self.assertFalse(os.path.lexists(run.ledger_path))
        unknown = manager.cancel('job-' + 'f' * 32)
        self.assertEqual(unknown.status, 'NOT_FOUND')
        self.assertEqual(unknown.code, 'UNKNOWN_JOB')
        self.assertEqual(run.build_fake.cancel_count, 0)
        self.assertEqual(run.test_fake.cancel_count, 0)

    def test_cancel_during_build_stops_before_test_and_is_idempotent(self):
        run = self.run_harness()
        manager = run.jobs()
        job_id = manager.job_id_for(run.plan_id)
        self.assertRegex(job_id, r'^job-[0-9a-f]{32}$')
        cancel_results = []

        def cancel_while_running(fake, prepared):
            cancel_results.append(manager.cancel(job_id, now=NOW))

        run.build_fake.on_run = cancel_while_running
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'CANCELLED')
        self.assertEqual(job.code, 'CANCELED')
        self.assertFalse(job.ok)
        self.assertEqual(job.job_id, job_id)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(run.build_fake.cancel_count, 1)
        self.assertEqual(len(run.build_fake.cancel_calls), 1)
        self.assertEqual(job.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(run.authority.get_lease(job.lease_id)['status'],
                         'CANCELED')
        ledger = eb.BudgetLedger.load(
            run.run_dir, workspace_root=run.workspace).snapshot()
        self.assertEqual(ledger['status'], 'CANCELED')
        self.assertEqual(ledger['attempts'],
                         {'total': 1, 'build': 1, 'test': 0})
        # Repeating cancel on a terminal job is idempotent and issues no new
        # executor cancellation; the shared failed/cancelled job can still be
        # attached to another Finding without rerunning anything.
        repeated = manager.cancel(job_id, now=NOW)
        self.assertEqual(repeated.status, 'CANCELLED')
        self.assertEqual(run.build_fake.cancel_count, 1)
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, job_id)
        self.assertEqual(second.status, 'CANCELLED')
        self.assertEqual(len(second.associations), 2)
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 0))

    def test_cancel_during_test_maps_cancelled_and_cleans_active_attempt(self):
        run = self.run_harness()
        manager = run.jobs()
        job_id = manager.job_id_for(run.plan_id)
        run.test_fake.on_run = lambda fake, prepared: manager.cancel(job_id)
        job = run.submit(manager)
        self.assertEqual(job.status, 'CANCELLED')
        self.assertEqual(job.code, 'CANCELED')
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))
        self.assertEqual(run.test_fake.cancel_count, 1)
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        self.assertEqual(job.budget['status'], 'CANCELED')

    def test_offline_job_flow_never_spawns_process_socket_or_real_docker(self):
        run = self.run_harness()
        manager = run.jobs()
        with mock.patch.object(
                subprocess, 'run',
                side_effect=AssertionError('real subprocess forbidden')), \
                mock.patch.object(
                    subprocess, 'Popen',
                    side_effect=AssertionError('real process forbidden')), \
                mock.patch.object(
                    socket, 'socket',
                    side_effect=AssertionError('network/socket forbidden')):
            first = run.submit(manager, finding_ids=('FIND-001',))
            second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(first.job_id, second.job_id)
        self.assertEqual(first.status, 'COMPLETED')
        self.assertTrue(first.simulated)
        self.assertFalse(first.synthetic)
        self.assertFalse(first.executed_real)
        self.assertFalse(first.executed)
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))

    def test_existing_synthetic_executor_integrates_but_never_claims_real_execution(self):
        run = self.run_harness()
        synthetic = ex.SyntheticExecutor(outcome='COMPLETED')
        manager = run.jobs(build_executor=synthetic, test_executor=synthetic)
        job = run.submit(manager, finding_ids=('FIND-001', 'FIND-002'))
        self.assertEqual(job.status, 'COMPLETED')
        self.assertTrue(job.ok)
        self.assertTrue(job.synthetic)
        self.assertTrue(job.simulated)
        self.assertFalse(job.executed)
        self.assertFalse(job.executed_real)
        self.assertEqual(job.backend, 'synthetic')
        self.assertEqual(job.build['enforcement'], 'NONE_SYNTHETIC')
        self.assertEqual(job.test['enforcement'], 'NONE_SYNTHETIC')
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        self.assertEqual(set(job.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(job.associations), 2)
        for association in job.associations:
            self.assertTrue(association.synthetic)
            self.assertTrue(association.simulated)
            self.assertFalse(association.executed_real)


class FakeDockerCliRunner:
    """Deterministic in-process Docker CLI simulator for recipe-job tests.

    It never starts Docker.  It models only the fixed subset of commands the
    real adapter may issue, derives the inspected isolation document from the
    actual ``docker create`` argv, and simulates configure/build/ctest side
    effects exclusively inside the controller-managed ``/work`` bind mount.
    """

    def __init__(self):
        self.calls = []
        self.containers = {}
        self.by_name = {}
        self.create_argvs = []
        self.create_commands = []
        self.work_mounts = []
        self.artifact_trace = []
        self.saw_shared_artifacts = False
        self.fail_on_prefix = None
        self.fail_rm_prefix = None
        self.fail_rm_count = 0
        self._counter = 0
        self.version = {
            'Client': {'Version': '27.1.1', 'ApiVersion': '1.46',
                       'Os': 'linux', 'Arch': 'amd64'},
            'Server': {'Version': '27.1.1', 'ApiVersion': '1.46',
                       'Os': 'linux', 'Arch': 'amd64'},
        }
        self.info = {
            'ServerVersion': '27.1.1', 'OSType': 'linux',
            'Architecture': 'x86_64', 'CgroupVersion': '2',
            'CgroupDriver': 'systemd', 'NCPU': 8, 'MemTotal': 32 * GIB,
            'SecurityOptions': [
                'name=seccomp,profile=builtin', 'name=rootless'],
            'Runtimes': {'runc': {'path': 'runc'}},
        }
        self.image = {
            'Id': IMAGE_DIGEST, 'RepoTags': [],
            'RepoDigests': ['rtc-approved@' + IMAGE_DIGEST],
            'Os': 'linux', 'Architecture': 'amd64',
        }

    @staticmethod
    def _ok(stdout=''):
        return db.CommandResult(returncode=0, stdout=stdout, stderr='')

    @staticmethod
    def _option(tokens, name):
        value = None
        for index, token in enumerate(tokens):
            if token == name and index + 1 < len(tokens):
                value = tokens[index + 1]
            elif token.startswith(name + '='):
                value = token[len(name) + 1:]
        return value

    @staticmethod
    def _values(tokens, name):
        values = []
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == name and index + 1 < len(tokens):
                values.append(tokens[index + 1])
                index += 2
                continue
            if token.startswith(name + '='):
                values.append(token[len(name) + 1:])
            index += 1
        return values

    def _mounts(self, tokens):
        result = []
        for spec in self._values(tokens, '--mount'):
            entry = {'Type': 'bind'}
            readonly = False
            for part in spec.split(','):
                if '=' in part:
                    key, value = part.split('=', 1)
                    if key == 'type':
                        entry['Type'] = value
                    elif key == 'source':
                        entry['Source'] = value
                    elif key == 'target':
                        entry['Destination'] = value
                elif part in ('readonly', 'ro'):
                    readonly = True
            entry['RW'] = not readonly
            result.append(entry)
        return result

    def _create_document(self, argv):
        create = list(argv[2:])
        image_index = next(
            index for index, token in enumerate(create)
            if token.startswith('sha256:'))
        options = create[:image_index]
        command = tuple(create[image_index + 1:])
        self._counter += 1
        container_id = 'c' * 56 + format(self._counter, '08x')
        name = self._option(options, '--name')
        labels = {}
        for item in self._values(options, '--label'):
            key, value = item.split('=', 1)
            labels[key] = value
        tmpfs = {}
        for spec in self._values(options, '--tmpfs'):
            destination, settings = spec.split(':', 1)
            tmpfs[destination] = settings
        cpus = self._option(options, '--cpus') or '0'
        nano = int(float(cpus) * 1_000_000_000)
        doc = {
            'Id': container_id,
            'Name': '/' + (name or ''),
            'Config': {
                'User': self._option(options, '--user'),
                'Image': create[image_index],
                'Labels': labels,
                'NetworkDisabled': '--network=none' in options,
                'OpenStdin': False,
                'Tty': False,
                'Cmd': list(command),
            },
            'HostConfig': {
                'ReadonlyRootfs': '--read-only' in options,
                'NetworkMode': self._option(options, '--network') or '',
                'CapDrop': self._values(options, '--cap-drop'),
                'CapAdd': self._values(options, '--cap-add'),
                'Privileged': '--privileged' in options,
                'SecurityOpt': self._values(options, '--security-opt'),
                'PidMode': self._option(options, '--pid') or '',
                'IpcMode': self._option(options, '--ipc') or '',
                'UTSMode': self._option(options, '--uts') or '',
                'UsernsMode': self._option(options, '--userns') or '',
                'CgroupnsMode': self._option(options, '--cgroupns') or '',
                'Runtime': self._option(options, '--runtime') or '',
                'Devices': [],
                'DeviceRequests': None,
                'Binds': [],
                'Tmpfs': tmpfs,
                'PidsLimit': int(self._option(options, '--pids-limit') or '0'),
                'Memory': int(self._option(options, '--memory') or '0'),
                'MemorySwap': int(
                    self._option(options, '--memory-swap') or '0'),
                'NanoCpus': nano,
                'CpuQuota': 0,
                'CpuPeriod': 0,
                'Workdir': self._option(options, '--workdir') or '',
            },
            'Mounts': self._mounts(options),
            '_command': command,
            '_argv': tuple(argv),
            '_exit_code': 0,
        }
        return doc

    def _workspace(self, doc):
        matches = [entry for entry in doc['Mounts']
                   if entry.get('Destination') == '/work']
        if len(matches) != 1 or matches[0].get('Type') != 'bind':
            raise AssertionError('recipe container must bind /work')
        if matches[0].get('RW') is not True:
            raise AssertionError('/work bind must be read-write')
        return Path(matches[0]['Source'])

    def _simulate_step(self, doc):
        command = doc['_command']
        if self.fail_on_prefix is not None and command[:len(self.fail_on_prefix)] == self.fail_on_prefix:
            doc['_exit_code'] = 2
            return
        workspace = self._workspace(doc)
        self.work_mounts.append(str(workspace))
        if command[:1] == ('cmake',) and '-S' in command:
            source_mounts = [entry for entry in doc['Mounts']
                             if entry.get('Destination') == '/src']
            if (len(source_mounts) != 1
                    or source_mounts[0].get('RW') is not False
                    or not (Path(source_mounts[0]['Source']) / 'CMakeLists.txt').is_file()):
                raise AssertionError('configure container cannot see read-only /src')
            build = workspace / 'build'
            build.mkdir(exist_ok=True)
            (build / 'build.ninja').write_text(
                'generated-by-configure', encoding='utf-8')
            self.artifact_trace.append(('configure', str(workspace)))
        elif command[:2] == ('cmake', '--build'):
            build = workspace / 'build'
            if (build / 'build.ninja').read_text(encoding='utf-8') != 'generated-by-configure':
                raise AssertionError('build did not share configure workspace')
            (build / 'synthetic_example_test').write_text(
                'built-by-fake-ninja', encoding='utf-8')
            self.artifact_trace.append(('build', str(workspace)))
        elif command[:1] == ('ctest',):
            binary = workspace / 'build' / 'synthetic_example_test'
            if binary.read_text(encoding='utf-8') != 'built-by-fake-ninja':
                raise AssertionError('ctest did not share build workspace')
            self.saw_shared_artifacts = True
            self.artifact_trace.append(('ctest', str(workspace)))

    def handle(self, argv):
        rest = argv[1:]
        if rest == ('version', '--format', '{{json .}}'):
            return self._ok(json.dumps(self.version))
        if rest == ('info', '--format', '{{json .}}'):
            return self._ok(json.dumps(self.info))
        if (len(rest) == 5 and rest[:3] == ('image', 'inspect', '--format')
                and rest[3] == '{{json .}}'):
            return self._ok(json.dumps(self.image))
        if rest[:1] == ('create',):
            doc = self._create_document(argv)
            self.create_argvs.append(tuple(argv))
            self.create_commands.append(doc['_command'])
            self.containers[doc['Id']] = doc
            self.by_name[doc['Name']] = doc['Id']
            return self._ok(doc['Id'] + '\n')
        if (len(rest) == 6 and rest[:4] == ('inspect', '--type', 'container', '--format')
                and rest[4] == '{{json .}}'):
            target = rest[5]
            container_id = target if target in self.containers else self.by_name.get('/' + target)
            if container_id is None:
                return db.CommandResult(1, '', 'No such container: ' + target)
            return self._ok(json.dumps(self.containers[container_id]))
        if rest[:1] == ('start',) and len(rest) == 2:
            doc = self.containers.get(rest[1])
            if doc is None:
                return db.CommandResult(1, '', 'No such container')
            self._simulate_step(doc)
            return self._ok(rest[1] + '\n')
        if rest[:1] == ('wait',) and len(rest) == 2:
            doc = self.containers.get(rest[1])
            if doc is None:
                return db.CommandResult(1, '', 'No such container')
            return self._ok(str(doc['_exit_code']) + '\n')
        if rest[:1] == ('kill',) and len(rest) >= 3:
            return self._ok(rest[-1] + '\n')
        if rest[:3] == ('rm', '--force', '--volumes') and len(rest) == 4:
            container_id = rest[3]
            existing_doc = self.containers.get(container_id)
            if (existing_doc is not None and self.fail_rm_prefix is not None
                    and self.fail_rm_count > 0
                    and existing_doc['_command'][:len(self.fail_rm_prefix)]
                    == self.fail_rm_prefix):
                self.fail_rm_count -= 1
                return db.CommandResult(1, '', 'simulated removal failure')
            doc = self.containers.pop(container_id, None)
            if doc is None:
                return db.CommandResult(1, '', 'No such container')
            self.by_name.pop(doc['Name'], None)
            return self._ok(container_id + '\n')
        raise AssertionError('unexpected docker command: ' + repr(argv))

    def run(self, argv, *, timeout):
        recorded = tuple(argv)
        if isinstance(argv, str) or not isinstance(argv, (list, tuple)):
            raise AssertionError('runner requires an argument list')
        if recorded[0] != 'docker':
            raise AssertionError('only the fixed docker executable is allowed')
        self.calls.append((recorded, timeout))
        return self.handle(recorded)

    def subcommands(self):
        return [argv[1] if argv[1] != 'image' else 'image ' + argv[2]
                for argv, _timeout in self.calls]


class ReviewRegressionTests(JobsTestBase):
    def test_context_overrides_are_denied_and_only_recipe_defaults_are_used(self):
        run = self.run_harness()
        manager = run.jobs()
        baseline = manager.job_id_for(run.plan_id)
        self.assertIsNotNone(baseline)
        denied_contexts = [
            {'environment': {'network': 'host'}},
            {'environment': {'network': 'none'}},
            {'network': 'host'},
            {'collectors': ['asan']},
            {'detectors': ['asan']},
            {'build_config': {'generator': 'Ninja', 'configuration': 'Debug'}},
            {'build_config': {'generator': 'Makefiles', 'configuration': 'Release'}},
            {'build_config': {'generator': 'Ninja', 'configuration': 'Release'},
             'environment': {'network': 'none'}},
            {'command': 'id'},
            ['build_config'],
        ]
        for context in denied_contexts:
            with self.subTest(context=context):
                self.assertIsNone(manager.job_id_for(run.plan_id, context=context))
                denied = run.submit(manager, finding_ids=('FIND-001',),
                                    context=context)
                self.assertEqual(denied.status, 'BLOCKED')
                self.assertEqual(denied.code, 'INVALID_CACHE_CONTEXT')
                self.assertIsNone(denied.job_id)
                self.assertFalse(denied.executed)
        self.assertEqual(run.shared.events, [])
        self.assertEqual(manager.jobs, ())
        self.assertFalse(os.path.lexists(run.ledger_path))
        # Supplying exactly the trusted recipe default is not an override and
        # yields the same identity as omitting the context.
        default_context = {
            'build_config': {'generator': 'Ninja', 'configuration': 'Release'}}
        self.assertEqual(
            manager.job_id_for(run.plan_id, context=default_context), baseline)
        completed = run.submit(manager, finding_ids=('FIND-001',),
                               context=default_context)
        self.assertEqual(completed.status, 'COMPLETED')
        self.assertEqual(completed.job_id, baseline)

    def test_project_recipe_version_and_commands_digest_invalidate_job_and_test_keys(self):
        recipe = recipes.BUILTIN_RECIPE
        version_two = replace(recipe, version=2)
        changed_commands = replace(
            recipe,
            build_steps=recipe.build_steps + (('cmake', '--version'),))
        self.assertNotEqual(version_two.commands_digest(),
                            recipe.commands_digest())
        self.assertNotEqual(changed_commands.commands_digest(),
                            recipe.commands_digest())

        base_run = self.run_harness(run_id='20261220-111111')
        base_job = base_run.submit(base_run.jobs())
        self.assertEqual(base_job.status, 'COMPLETED')
        self.assertEqual(base_job.recipe_version, 1)
        self.assertEqual(base_job.recipe_commands_digest,
                         recipe.commands_digest())

        version_run = self.run_harness(run_id='20261220-111112')
        version_job = version_run.submit(version_run.jobs(
            recipes_registry={RECIPE_ID: version_two}))
        self.assertEqual(version_job.status, 'COMPLETED')
        self.assertEqual(version_job.recipe_version, 2)
        self.assertNotEqual(version_job.recipe_commands_digest,
                            base_job.recipe_commands_digest)
        self.assertNotEqual(version_job.build_key, base_job.build_key)
        self.assertNotEqual(version_job.test_key, base_job.test_key)
        self.assertNotEqual(version_job.job_id, base_job.job_id)

        command_run = self.run_harness(run_id='20261220-111113')
        command_job = command_run.submit(command_run.jobs(
            recipes_registry={RECIPE_ID: changed_commands}))
        self.assertEqual(command_job.status, 'COMPLETED')
        self.assertNotEqual(command_job.recipe_commands_digest,
                            base_job.recipe_commands_digest)
        self.assertNotEqual(command_job.build_key, base_job.build_key)
        self.assertNotEqual(command_job.test_key, base_job.test_key)
        self.assertNotEqual(command_job.job_id, base_job.job_id)

    def test_unknown_finding_ids_are_rejected_before_any_side_effect(self):
        run = self.run_harness()
        manager = run.jobs()
        for finding_ids in (('FIND-999',), ('FIND-001', 'FIND-999')):
            with self.subTest(finding_ids=finding_ids):
                denied = run.submit(manager, finding_ids=finding_ids)
                self.assertEqual(denied.status, 'REJECTED')
                self.assertEqual(denied.code, 'UNKNOWN_FINDING')
                self.assertIsNone(denied.job_id)
                self.assertFalse(denied.ok)
                self.assertFalse(denied.executed)
        self.assertEqual(run.shared.events, [])
        self.assertEqual(manager.jobs, ())
        self.assertFalse(os.path.lexists(run.ledger_path))
        # A missing or malformed run state cannot authorize a job either.
        state_path = run.run_dir / 'state.json'
        state_path.write_text('{not-json', encoding='utf-8')
        blocked = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(blocked.status, 'BLOCKED')
        self.assertEqual(blocked.code, 'RUN_STATE_UNAVAILABLE')
        self.assertEqual(run.shared.events, [])
        self.assertEqual(manager.jobs, ())

    def test_persisted_registry_shares_completed_job_across_fresh_instances_without_replay(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        first = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED')
        self.assertEqual(first.backend, 'docker')
        create_count = len(runner.create_commands)
        self.assertGreater(create_count, 0)
        jobs_dir = run.run_dir / 'execution' / 'jobs'
        self.assertTrue(jobs_dir.is_dir())
        self.assertFalse(jobs_dir.is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(jobs_dir).st_mode), 0o700)
        job_files = sorted(jobs_dir.glob('*.json'))
        self.assertEqual(len(job_files), 1)
        for job_file in job_files:
            info = os.lstat(job_file)
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            stored = json.loads(job_file.read_text(encoding='utf-8'))
            self.assertEqual(stored['job']['job_id'], first.job_id)
            self.assertEqual(stored['job']['finding_ids'], ['FIND-001'])
        # Fresh manager, fresh authority with no grants, fresh runner: the
        # second Finding attaches to the persisted completed job with no
        # authorization, budget or executor replay.
        fresh_authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        fresh_runner = FakeDockerCliRunner()
        restarted = run.jobs(authority=fresh_authority,
                             build_executor=None, test_executor=None,
                             runner=fresh_runner)
        self.assertIsNotNone(restarted.get(first.job_id))
        second = run.submit(restarted, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, first.job_id)
        self.assertEqual(second.status, 'COMPLETED')
        self.assertTrue(second.ok)
        self.assertEqual(set(second.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(second.associations), 2)
        self.assertEqual(fresh_runner.calls, [])
        stored = json.loads(job_files[0].read_text(encoding='utf-8'))
        self.assertEqual(stored['job']['finding_ids'], ['FIND-001', 'FIND-002'])
        # Another fresh manager still sees both associations; repeating a
        # known Finding is idempotent and never executes again.
        third_manager = run.jobs(authority=fresh_authority,
                                 build_executor=None, test_executor=None,
                                 runner=fresh_runner)
        repeated = run.submit(third_manager, finding_ids=('FIND-001',))
        self.assertEqual(repeated.job_id, first.job_id)
        self.assertEqual(set(repeated.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(repeated.associations), 2)
        self.assertEqual(fresh_runner.calls, [])
        self.assertFalse((run.run_dir / 'execution' / 'jobs' / 'workspaces'
                          / first.job_id).exists())

    def test_fresh_manager_constructed_before_job_completion_loads_persisted_result(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        first_manager = run.jobs(build_executor=None, test_executor=None,
                                 runner=runner)
        fresh_authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        fresh_runner = FakeDockerCliRunner()
        early_manager = run.jobs(authority=fresh_authority,
                                 build_executor=None, test_executor=None,
                                 runner=fresh_runner)
        self.assertIsNone(early_manager.get('job-' + '0' * 32))
        first = run.submit(first_manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED')
        # early_manager was constructed before any state existed; it must
        # lazily load the persisted completed job and attach FIND-002 without
        # consuming any grant or invoking its own executor.
        second = run.submit(early_manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, first.job_id)
        self.assertEqual(second.status, 'COMPLETED')
        self.assertEqual(set(second.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(second.associations), 2)
        self.assertEqual(fresh_runner.calls, [])
        stored = json.loads(next(
            (run.run_dir / 'execution' / 'jobs').glob('*.json')
        ).read_text(encoding='utf-8'))
        self.assertEqual(stored['job']['finding_ids'], ['FIND-001', 'FIND-002'])
        self.assertEqual(early_manager.get(first.job_id).status, 'COMPLETED')

    def test_unsafe_or_tampered_registry_storage_fails_closed(self):
        run = self.run_harness()
        outside = self.root / 'outside-jobs'
        outside.mkdir(mode=0o700)
        jobs_dir = run.run_dir / 'execution' / 'jobs'
        os.symlink(outside, jobs_dir)
        with self.assertRaises(ej.JobsError) as caught:
            run.jobs()
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')
        self.assertEqual(list(outside.iterdir()), [])
        jobs_dir.unlink()

        # Loosened permissions on an existing state file fail closed.
        run2 = self.run_harness(run_id='20261220-121212')
        manager = run2.jobs()
        job = run2.submit(manager)
        self.assertEqual(job.status, 'COMPLETED')
        job_file = next((run2.run_dir / 'execution' / 'jobs').glob('*.json'))
        os.chmod(job_file, 0o644)
        with self.assertRaises(ej.JobsError) as caught:
            run2.jobs()
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')

        # A symlinked execution ancestor is refused even when the jobs leaf
        # itself would otherwise look private.
        run3 = self.run_harness(run_id='20261220-131313')
        outside_exec = self.root / 'outside-exec'
        outside_exec.mkdir(mode=0o700)
        execution_dir = run3.run_dir / 'execution'
        force_rmtree(execution_dir)
        os.symlink(outside_exec, execution_dir)
        with self.assertRaises(ej.JobsError) as caught:
            run3.jobs()
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')
        self.assertEqual(list(outside_exec.iterdir()), [])

    def test_distinct_plan_ledger_conflict_is_structured_not_wrong_result_reuse(self):
        run = self.run_harness()
        manager = run.jobs()
        first = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED')
        second_plan = ep.build_plan(
            run.catalog, run.config, profile='quick',
            project_id=run.project_id, run_id=run.run_id)
        ep.persist_plan(run.run_dir, second_plan)
        second_plan_id = ep.plan_id(second_plan)
        self.assertNotEqual(second_plan_id, run.plan_id)
        run.issue(actions=('build', 'test'), plan=second_plan)
        denied = run.submit(manager, finding_ids=('FIND-002',),
                            plan_id=second_plan_id)
        self.assertEqual(denied.status, 'CONFLICT')
        self.assertEqual(denied.code, 'LEDGER_CONFLICT')
        self.assertIsNone(denied.job_id)
        self.assertFalse(denied.ok)
        self.assertFalse(denied.executed)
        self.assertIsNone(denied.build)
        self.assertEqual((run.build_fake.run_count, run.test_fake.run_count),
                         (1, 1))
        original = manager.get(first.job_id)
        self.assertEqual(original.status, 'COMPLETED')
        self.assertEqual(set(original.finding_ids), {'FIND-001'})
        self.assertEqual(manager.job_id_for(second_plan_id) != first.job_id, True)

    def test_real_docker_executor_recipe_path_runs_isolated_configure_build_and_ctest(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        self.assertIsInstance(manager._build_executor, db.DockerExecutor)
        self.assertIsInstance(manager._test_executor, db.DockerExecutor)
        first = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED', first.as_dict())
        self.assertTrue(first.ok)
        self.assertEqual(first.backend, 'docker')
        self.assertFalse(first.synthetic)
        self.assertTrue(first.simulated)
        self.assertFalse(first.executed_real)
        self.assertFalse(first.executed)
        second = run.submit(manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, first.job_id)
        self.assertEqual(second.status, 'COMPLETED')
        job = manager.get(first.job_id)
        self.assertEqual(set(job.finding_ids), {'FIND-001', 'FIND-002'})
        self.assertEqual(len(job.associations), 2)

        recipe = recipes.BUILTIN_RECIPE
        expected_build = list(recipe.commands_for('build', [TEST_ID]))
        expected_test = list(recipe.commands_for('test', [TEST_ID]))
        self.assertEqual(runner.create_commands,
                         list(expected_build) + list(expected_test))
        self.assertEqual(len(runner.create_commands), 3)
        for command in runner.create_commands:
            self.assertNotIn('/bin/true', command)
            self.assertFalse(command[:1] in (('/bin/sh',), ('sh',), ('bash',)))
        configure, build, ctest = runner.create_commands
        self.assertEqual(configure[:1], ('cmake',))
        self.assertIn('-S', configure)
        self.assertIn('/src', configure)
        self.assertIn('/work/build', configure)
        self.assertEqual(build, ('cmake', '--build', '/work/build'))
        self.assertEqual(ctest[0], 'ctest')
        self.assertIn('--test-dir', ctest)
        self.assertEqual(ctest[ctest.index('--test-dir') + 1], '/work/build')
        # Every issued create argv contains the approved isolation flags,
        # bounded resources, read-only /src and one shared controller-owned
        # writable /work bind mount; never a host path chosen by the caller.
        self.assertEqual(len(runner.create_argvs), 3)
        for argv in runner.create_argvs:
            self.assertIn('--read-only', argv)
            self.assertIn('--user=65532:65532', argv)
            self.assertIn('--cap-drop=ALL', argv)
            self.assertIn('--security-opt=no-new-privileges:true', argv)
            self.assertIn('--network=none', argv)
            self.assertIn('--ipc=none', argv)
            self.assertIn('--cgroupns=private', argv)
            self.assertIn('--pids-limit=128', argv)
            self.assertIn('--memory=' + str(8 * GIB), argv)
            self.assertIn('--memory-swap=' + str(8 * GIB), argv)
            self.assertIn('--cpus=4', argv)
            self.assertTrue(any(token.startswith('type=bind,')
                                and 'target=/src,readonly' in token
                                for token in argv))
            workspace_mounts = [
                token for token in argv
                if token.startswith('type=bind,')
                and 'target=/work' in token]
            self.assertEqual(len(workspace_mounts), 1)
            self.assertNotIn('readonly', workspace_mounts[0])
            self.assertFalse(any(token.startswith('/work:') for token in argv))
        self.assertTrue(runner.saw_shared_artifacts)
        self.assertEqual(len(set(runner.work_mounts)), 1)
        workspace_path = Path(runner.work_mounts[0])
        self.assertIn(str(run.run_dir.resolve() / 'execution' / 'jobs'), str(workspace_path))
        self.assertEqual([item[0] for item in runner.artifact_trace],
                         ['configure', 'build', 'ctest'])
        self.assertFalse(workspace_path.exists())
        self.assertEqual(job.workspace_cleanup, 'CLEAN')
        # Phase commands, statuses and cleanup are recorded on the job.
        self.assertEqual(job.build['phase'], 'build')
        self.assertEqual(job.build['status'], 'COMPLETED')
        self.assertEqual(job.build['cleanup'], 'CLEAN')
        self.assertEqual(job.build['enforcement'], 'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        build_commands = job.build['commands']
        self.assertEqual(len(build_commands), 2)
        self.assertEqual([item['argv'] for item in build_commands],
                         [list(step) for step in expected_build])
        for item in build_commands:
            self.assertEqual(item['status'], 'COMPLETED')
            self.assertEqual(item['exit_code'], 0)
            self.assertEqual(item['cleanup'], 'CLEAN')
            self.assertTrue(item['started'])
            self.assertFalse(item['ok'] is False)
        self.assertEqual(job.test['phase'], 'test')
        self.assertEqual(job.test['status'], 'COMPLETED')
        self.assertEqual(job.test['cleanup'], 'CLEAN')
        self.assertEqual(job.test['enforcement'], 'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        test_commands = job.test['commands']
        self.assertEqual([item['argv'] for item in test_commands],
                         [list(step) for step in expected_test])
        self.assertEqual(test_commands[0]['status'], 'COMPLETED')
        self.assertEqual(test_commands[0]['exit_code'], 0)
        self.assertEqual(test_commands[0]['cleanup'], 'CLEAN')
        self.assertEqual(job.attempts, {'total': 2, 'build': 1, 'test': 1})
        self.assertNotIn('create', [cmd for cmd in runner.subcommands()
                                    if cmd not in ('version', 'info', 'image inspect', 'create', 'inspect', 'start', 'wait', 'rm', 'kill')])
        self.assertNotIn('pull', runner.subcommands())
        self.assertFalse(any('/bin/true' in token for argv, _timeout in runner.calls
                             for token in argv))

    def test_recipe_executor_rejects_unmarked_or_tampered_workspace_and_weakened_mounts(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        executor = db.DockerExecutor(
            runner=runner, owner_token='owner-test-direct',
            workspace_capacity=DEFAULT_WORKSPACE_CAPACITY)
        recipe = recipes.BUILTIN_RECIPE
        limits = eb.effective_limits(
            'standard', admin_max=admin_policy(), host_capacity=host_capacity())
        # An arbitrary host directory is never accepted as a build workspace.
        arbitrary = self.root / 'arbitrary-host-dir'
        arbitrary.mkdir()
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare_recipe(
                ex.ExecutionPlan.from_plan(run.plan), snapshot_dir=str(run.snapshot_dir),
                limits=limits, recipe=recipe, phase='build',
                workspace_dir=str(arbitrary))
        self.assertIn(caught.exception.code,
                      ('WORKSPACE_UNSAFE', 'WORKSPACE_UNAVAILABLE'))
        self.assertEqual(runner.calls, [])
        # A properly marked workspace is accepted and checksum-bound.
        ws_root = run.run_dir / 'execution' / 'jobs' / 'workspaces'
        ws_root.parent.mkdir(parents=True, mode=0o700)
        os.chmod(ws_root.parent, 0o700)
        os.chmod(run.run_dir / 'execution', 0o700)
        ws = ej._workspace.BuildWorkspace.create(
            ws_root, job_id='job-' + 'a' * 32, plan_id=run.plan_id,
            run_id=run.run_id, owner_token=executor.owner_token)
        prepared = executor.prepare_recipe(
            ex.ExecutionPlan.from_plan(run.plan), snapshot_dir=str(run.snapshot_dir),
            limits=limits, recipe=recipe, phase='build',
            workspace_dir=str(ws.path))
        self.assertEqual(prepared.phase, 'build')
        self.assertEqual(prepared.steps, recipe.commands_for('build', [TEST_ID]))
        self.assertNotIn('/bin/true', prepared.create_argv)
        self.assertIn(
            'type=bind,source=' + str(ws.path.resolve()) + ',target=/work',
            prepared.create_argv)
        # Snapshot tampering of the workspace marker blocks before run.
        os.unlink(ws.marker_path)
        with self.assertRaises(ex.ExecutorError):
            executor.prepare_recipe(
                ex.ExecutionPlan.from_plan(run.plan), snapshot_dir=str(run.snapshot_dir),
                limits=limits, recipe=recipe, phase='test',
                workspace_dir=str(ws.path))
        ws.cleanup()

    def test_real_docker_executor_build_failure_records_failed_step_and_runs_no_test(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        runner.fail_on_prefix = ('cmake', '--build')
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'BUILD_FAILED')
        self.assertEqual(job.code, 'BUILD_FAILED')
        self.assertFalse(job.ok)
        self.assertEqual(len(runner.create_commands), 2)
        self.assertEqual(runner.create_commands[0][:3],
                         ('cmake', '-S', '/src'))
        self.assertEqual(runner.create_commands[1],
                         ('cmake', '--build', '/work/build'))
        self.assertIsNone(job.test)
        self.assertEqual(job.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(job.build['status'], 'EXECUTION_FAILED')
        self.assertEqual(job.build['exit_code'], 2)
        self.assertEqual(job.build['commands'][0]['status'], 'COMPLETED')
        self.assertEqual(job.build['commands'][1]['status'], 'EXECUTION_FAILED')
        self.assertEqual(job.build['commands'][1]['exit_code'], 2)
        self.assertEqual(job.build['commands'][1]['cleanup'], 'CLEAN')
        self.assertEqual(job.workspace_cleanup, 'CLEAN')
        self.assertEqual(len(set(runner.work_mounts)), 1)
        self.assertFalse(Path(runner.work_mounts[0]).exists())

    def test_failed_rm_keeps_workspace_pending_until_reconcile_proves_removal(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        runner.fail_rm_prefix = ('ctest',)
        runner.fail_rm_count = 1
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'CLEANUP_PENDING')
        self.assertEqual(job.code, 'CLEANUP_FAILED')
        self.assertFalse(job.ok)
        self.assertEqual(job.workspace_cleanup, 'CLEANUP_PENDING')
        self.assertEqual(job.test['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(job.test['outcome'], 'COMPLETED')
        self.assertEqual(job.test['exit_code'], 0)
        self.assertEqual(job.test['commands'][0]['status'], 'CLEANUP_PENDING')
        workspace_path = Path(runner.work_mounts[0])
        self.assertTrue(workspace_path.is_dir())
        self.assertTrue((workspace_path / 'build' / 'synthetic_example_test').is_file())
        self.assertEqual(len(runner.containers), 1)
        record = manager._jobs[job.job_id]
        self.assertIsNotNone(record.workspace)
        self.assertEqual(record.workspace_cleanup, 'CLEANUP_PENDING')
        # Once docker rm succeeds, reconcile removes the owned container and
        # only then cleans the retained workspace handle.
        reconciled = manager.reconcile(job.job_id)
        self.assertEqual(reconciled.job_id, job.job_id)
        self.assertEqual(reconciled.status, 'COMPLETED')
        self.assertTrue(reconciled.ok)
        self.assertIsNone(reconciled.code)
        self.assertEqual(reconciled.workspace_cleanup, 'CLEAN')
        self.assertEqual(reconciled.test['status'], 'COMPLETED')
        self.assertEqual(reconciled.test['cleanup'], 'CLEAN')
        self.assertEqual(reconciled.test['exit_code'], 0)
        self.assertEqual(
            reconciled.test['enforcement'],
            'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        self.assertEqual(reconciled.test['commands'][0]['status'], 'COMPLETED')
        self.assertEqual(reconciled.test['commands'][0]['cleanup'], 'CLEAN')
        self.assertEqual(runner.containers, {})
        self.assertFalse(workspace_path.exists())
        self.assertIsNone(manager._jobs[job.job_id].workspace)
        self.assertFalse(
            (run.run_dir / 'execution' / 'jobs'
             / (job.job_id + '.runtime.json')).exists())
        self.assertEqual(
            manager._authority.get_attempt(job.job_id)['state'], 'RECONCILED')

    def test_recipe_cancel_between_steps_summarizes_canceled_without_next_step(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        job_id = manager.job_id_for(run.plan_id)
        executor = manager._build_executor
        target = '_run_single' if hasattr(executor, '_run_single') else 'run'
        original = getattr(executor, target)
        calls = []
        canceled = []

        def cancel_at_handoff(job_arg, *args, **kwargs):
            calls.append(job_arg.job_id)
            if len(calls) == 2:
                canceled.append(manager.cancel(job_id))
            return original(job_arg, *args, **kwargs)

        with mock.patch.object(executor, target, side_effect=cancel_at_handoff):
            job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(canceled[0].job_id, job_id)
        self.assertEqual(job.status, 'CANCELLED')
        self.assertEqual(job.code, 'CANCELED')
        self.assertFalse(job.ok)
        self.assertIsNone(job.test)
        self.assertEqual(job.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(job.build['status'], 'CANCELED')
        self.assertEqual(job.build['code'], 'CANCELED')
        self.assertEqual(job.build['outcome'], 'CANCELED')
        self.assertIsNone(job.build['exit_code'])
        self.assertEqual(job.build['cleanup'], 'CLEAN')
        self.assertEqual(job.build['enforcement'],
                         'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        commands = job.build['commands']
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0]['status'], 'COMPLETED')
        self.assertEqual(commands[0]['exit_code'], 0)
        self.assertEqual(commands[0]['cleanup'], 'CLEAN')
        self.assertEqual(commands[1]['status'], 'NOT_RUN')
        self.assertFalse(commands[1]['started'])
        self.assertEqual(len(runner.create_commands), 1)
        self.assertEqual(job.workspace_cleanup, 'CLEAN')
        self.assertFalse(Path(runner.work_mounts[0]).exists())

    def test_cancel_after_recipe_prepare_before_run_lists_every_step_not_run(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        job_id = manager.job_id_for(run.plan_id)
        executor = manager._build_executor
        original_prepare = executor.prepare_recipe
        canceled = []

        def prepare_then_cancel(plan, **kwargs):
            prepared = original_prepare(plan, **kwargs)
            canceled.append(manager.cancel(job_id))
            return prepared

        with mock.patch.object(executor, 'prepare_recipe',
                               side_effect=prepare_then_cancel):
            job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(canceled[0].job_id, job_id)
        self.assertEqual(job.status, 'CANCELLED')
        self.assertEqual(job.code, 'CANCELED')
        self.assertIsNone(job.test)
        self.assertEqual(job.build['status'], 'CANCELED')
        self.assertEqual(job.build['cleanup'], 'CLEAN')
        self.assertEqual(job.build['enforcement'], 'NOT_VERIFIED')
        commands = job.build['commands']
        self.assertEqual(len(commands), 2)
        self.assertEqual([item['status'] for item in commands],
                         ['NOT_RUN', 'NOT_RUN'])
        self.assertFalse(any(item['started'] for item in commands))
        self.assertEqual(runner.create_commands, [])
        self.assertEqual(job.workspace_cleanup, 'CLEAN')
        self.assertFalse(
            (run.run_dir / 'execution' / 'jobs' / 'workspaces'
             / job.job_id).exists())

    def test_stale_manager_reloads_and_merges_associations_before_persisting(self):
        run = self.run_harness(
            findings=('FIND-001', 'FIND-002', 'FIND-003'))
        owner = run.jobs()
        first = run.submit(owner, finding_ids=('FIND-001',))
        self.assertEqual(first.status, 'COMPLETED')
        stale = run.jobs()
        second_manager = run.jobs()
        self.assertEqual(set(stale.get(first.job_id).finding_ids),
                         {'FIND-001'})
        second = run.submit(second_manager, finding_ids=('FIND-002',))
        self.assertEqual(second.job_id, first.job_id)
        self.assertEqual(set(second.finding_ids),
                         {'FIND-001', 'FIND-002'})
        self.assertEqual(set(stale.get(first.job_id).finding_ids),
                         {'FIND-001', 'FIND-002'})
        third = run.submit(stale, finding_ids=('FIND-003',))
        self.assertEqual(third.job_id, first.job_id)
        self.assertEqual(third.status, 'COMPLETED')
        self.assertEqual(set(third.finding_ids),
                         {'FIND-001', 'FIND-002', 'FIND-003'})
        self.assertEqual(
            {item.finding_id for item in third.associations},
            {'FIND-001', 'FIND-002', 'FIND-003'})
        self.assertEqual(len(third.associations), 3)
        job_file = next(
            (run.run_dir / 'execution' / 'jobs').glob('*.json'))
        stored = json.loads(job_file.read_text(encoding='utf-8'))
        self.assertEqual(stored['job']['finding_ids'],
                         ['FIND-001', 'FIND-002', 'FIND-003'])
        self.assertEqual(stored['finding_ids'],
                         ['FIND-001', 'FIND-002', 'FIND-003'])
        observed = run.jobs()
        self.assertEqual(set(observed.get(first.job_id).finding_ids),
                         {'FIND-001', 'FIND-002', 'FIND-003'})

    def test_jobs_listing_fails_closed_when_persisted_registry_is_tampered(self):
        run = self.run_harness()
        manager = run.jobs()
        job = run.submit(manager, finding_ids=('FIND-001',))
        self.assertEqual(job.status, 'COMPLETED')
        job_file = next(
            (run.run_dir / 'execution' / 'jobs').glob('*.json'))
        os.chmod(job_file, 0o644)
        with self.assertRaises(ej.JobsError) as caught:
            manager.jobs
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')
        with self.assertRaises(ej.JobsError) as caught:
            manager.get(job.job_id)
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')
        os.chmod(job_file, 0o600)
        job_file.write_text('{tampered', encoding='utf-8')
        with self.assertRaises(ej.JobsError) as caught:
            manager.jobs
        self.assertEqual(caught.exception.code, 'JOBS_REGISTRY_UNSAFE')

    def test_forged_prepared_job_cannot_run_shipped_recipe_steps(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        executor = db.DockerExecutor(
            runner=runner, owner_token='owner-test-forged',
            workspace_capacity=DEFAULT_WORKSPACE_CAPACITY)
        recipe = recipes.BUILTIN_RECIPE
        limits = eb.effective_limits(
            'standard', admin_max=admin_policy(), host_capacity=host_capacity())
        ws_root = run.run_dir / 'execution' / 'jobs' / 'workspaces'
        ws_root.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(run.run_dir / 'execution', 0o700)
        os.chmod(ws_root.parent, 0o700)
        ws = ej._workspace.BuildWorkspace.create(
            ws_root, job_id='job-' + 'c' * 32, plan_id=run.plan_id,
            run_id=run.run_id, owner_token=executor.owner_token)
        try:
            plan = ex.ExecutionPlan.from_plan(run.plan)
            prepared = executor.prepare_recipe(
                plan, snapshot_dir=str(run.snapshot_dir), limits=limits,
                recipe=recipe, phase='build', workspace_dir=str(ws.path))
            calls_before = len(runner.calls)
            forged_steps = replace(
                prepared, steps=(('sh', '-c', 'id'),),
                fixed_command=('sh', '-c', 'id'))
            with self.assertRaises(ex.ExecutorError) as caught:
                executor.run(forged_steps, timeout_seconds=60)
            self.assertEqual(caught.exception.code, 'INVALID_PREPARED_JOB')
            forged_single = replace(
                prepared, steps=(), phase=None, workspace_dir=None,
                fixed_command=('sh', '-c', 'id'),
                create_argv=prepared.create_argv[:-1] + ('sh', '-c', 'id'))
            with self.assertRaises(ex.ExecutorError) as caught:
                executor.run(forged_single, timeout_seconds=60)
            self.assertEqual(caught.exception.code, 'INVALID_PREPARED_JOB')
            self.assertEqual(len(runner.calls), calls_before)
            self.assertEqual(runner.create_commands, [])
        finally:
            ws.cleanup()

    def test_successful_recipe_run_reports_zero_exit_code(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        executor = db.DockerExecutor(
            runner=runner, owner_token='owner-test-exit',
            workspace_capacity=DEFAULT_WORKSPACE_CAPACITY)
        recipe = recipes.BUILTIN_RECIPE
        limits = eb.effective_limits(
            'standard', admin_max=admin_policy(), host_capacity=host_capacity())
        ws_root = run.run_dir / 'execution' / 'jobs' / 'workspaces'
        ws_root.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(run.run_dir / 'execution', 0o700)
        os.chmod(ws_root.parent, 0o700)
        ws = ej._workspace.BuildWorkspace.create(
            ws_root, job_id='job-' + 'd' * 32, plan_id=run.plan_id,
            run_id=run.run_id, owner_token=executor.owner_token)
        try:
            plan = ex.ExecutionPlan.from_plan(run.plan)
            prepared = executor.prepare_recipe(
                plan, snapshot_dir=str(run.snapshot_dir), limits=limits,
                recipe=recipe, phase='build', workspace_dir=str(ws.path))
            result = executor.run(prepared, timeout_seconds=120)
            self.assertEqual(result['status'], 'COMPLETED')
            self.assertTrue(result['ok'])
            self.assertIsNone(result['code'])
            self.assertEqual(result['outcome'], 'COMPLETED')
            self.assertIsNone(result['outcome_code'])
            self.assertEqual(result['exit_code'], 0)
            self.assertTrue(result['started'])
            self.assertEqual(result['cleanup'], 'CLEAN')
            self.assertEqual(result['enforcement'],
                             'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
            self.assertEqual([item['status'] for item in result['commands']],
                             ['COMPLETED', 'COMPLETED'])
            self.assertEqual([item['exit_code'] for item in result['commands']],
                             [0, 0])
        finally:
            ws.cleanup()


class WorkspaceCleanupHardeningTests(JobsTestBase):
    def _workspace(self, suffix='a'):
        ws_root = self.root / 'workspaces'
        return ej._workspace.BuildWorkspace.create(
            ws_root, job_id='job-' + suffix * 32, plan_id='a' * 64,
            run_id=RUN_ID, owner_token='owner-workspace-test')

    def test_cleanup_never_follows_symlinks_out_of_owned_workspace(self):
        ws = self._workspace('a')
        outside = self.root / 'outside-target'
        outside.mkdir(mode=0o700)
        victim = outside / 'victim.txt'
        victim.write_text('do-not-delete', encoding='utf-8')
        build = ws.path / 'build'
        build.mkdir()
        (build / 'object.o').write_bytes(b'object')
        nested = build / 'CMakeFiles' / 'deep'
        nested.mkdir(parents=True)
        (nested / 'artifact').write_text('artifact', encoding='utf-8')
        os.symlink(outside, ws.path / 'link-to-outside')
        os.symlink(victim, build / 'link-to-file')
        os.symlink(outside / 'missing', ws.path / 'dangling')
        os.mkfifo(ws.path / 'pipe')
        self.assertEqual(ws.cleanup(), 'CLEAN')
        self.assertFalse(os.path.lexists(ws.path))
        self.assertFalse(os.path.lexists(ws.marker_path))
        self.assertFalse(os.path.lexists(ws.lock_path))
        self.assertTrue(victim.is_file())
        self.assertEqual(victim.read_text(encoding='utf-8'), 'do-not-delete')
        self.assertEqual(sorted(os.listdir(outside)), ['victim.txt'])

    def test_cleanup_refuses_directory_with_untrusted_owner_and_can_retry(self):
        ws = self._workspace('b')
        child = ws.path / 'nested'
        child.mkdir()
        payload = child / 'payload'
        payload.write_text('keep-until-safe', encoding='utf-8')
        child_info = os.stat(child)
        real_fstat = os.fstat
        current_uid = os.geteuid() if hasattr(os, 'geteuid') else os.getuid()

        def wrong_owner_fstat(fd):
            info = real_fstat(fd)
            if stat.S_ISDIR(info.st_mode) and info.st_ino == child_info.st_ino:
                fields = list(info)
                fields[4] = current_uid + 1
                return os.stat_result(fields)
            return info

        with mock.patch.object(ej._workspace.os, 'fstat',
                               side_effect=wrong_owner_fstat):
            self.assertEqual(ws.cleanup(), 'CLEANUP_PENDING')
        self.assertTrue(ws.path.is_dir())
        self.assertTrue(payload.is_file())
        self.assertTrue(ws.marker_path.is_file())
        # The handle stays usable while pending; once the unsafe directory is
        # gone/owned again the same handle completes cleanup.
        self.assertEqual(ws.cleanup(), 'CLEAN')
        self.assertFalse(os.path.lexists(ws.path))
        self.assertFalse(os.path.lexists(ws.marker_path))


class _OneShotController:
    def __init__(self, response, directory):
        self.response = response
        self.path = os.path.join(directory, 'rtc-controller.sock')
        self.received = []
        self.errors = []
        self.server = None
        self.thread = None

    def __enter__(self):
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.settimeout(3)
        self.server.bind(self.path)
        self.server.listen(1)

        def serve():
            try:
                connection, _addr = self.server.accept()
                with connection:
                    connection.settimeout(3)
                    data = b''
                    while b'\n' not in data and len(data) < 65536:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.received.append(data)
                    response = self.response(data) if callable(self.response) else self.response
                    connection.sendall(response)
            except Exception as exc:  # captured for assertion only
                self.errors.append(exc)

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.thread.join(timeout=4)
        self.server.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass
        return False


def _controller_v2_reply(request_bytes, **fields):
    request = json.loads(request_bytes.decode('utf-8'))
    response = {
        'status': 'READY', 'ok': False, 'executed': False,
    }
    if request.get('operation') == 'execute':
        response['plan_id'] = request.get('plan_id')
        if 'run_id' in request:
            response['run_id'] = request['run_id']
        if 'intent' in request:
            response['intent'] = request['intent']
        if 'finding_id' in request:
            response['finding_ids'] = [request['finding_id']]
    elif request.get('operation') == 'cancel':
        response['plan_id'] = request.get('plan_id')
        if 'run_id' in request:
            response['run_id'] = request['run_id']
    response.update(fields)
    response['schema_version'] = 2
    response['request_id'] = request.get('request_id')
    response['operation'] = request.get('operation')
    return (json.dumps(response, sort_keys=True) + '\n').encode('utf-8')


class CliExecuteCancelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(force_rmtree, Path(self.temp.name))
        self.root = Path(self.temp.name).resolve()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.output = self.root / 'output'
        self.home = self.root / 'home'
        self.home.mkdir()
        out = io.StringIO()
        env_backup = dict(os.environ)
        os.environ['HOME'] = str(self.home)
        try:
            code = rtc.main(['init', '--project', str(self.project),
                             '--output', str(self.output), '--mode', 'auto'],
                            stdout=out)
        finally:
            os.environ.clear()
            os.environ.update(env_backup)
        self.assertEqual(code, 0, out.getvalue())
        reply = json.loads(out.getvalue())
        self.run_id = reply['run_id']
        self.workspace = Path(reply['data']['workspace_root'])
        self.plan_id = 'a' * 64

    def call_rtc(self, argv):
        out = io.StringIO()
        with mock.patch.object(socket, 'socket',
                               side_effect=AssertionError('socket must not be touched')) as sock, \
                mock.patch.object(subprocess, 'run',
                                  side_effect=AssertionError('real process forbidden')), \
                mock.patch.object(subprocess, 'Popen',
                                  side_effect=AssertionError('real process forbidden')):
            code = rtc.main(argv, stdout=out)
            self.assertFalse(sock.called and '--endpoint' not in argv)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        return code, json.loads(lines[0])

    def test_execute_without_controller_returns_structured_unavailable_no_fake_run(self):
        code, reply = self.call_rtc([
            'execute', '--plan-id', self.plan_id, '--finding-id', 'FIND-001',
            '--run', self.run_id, '--project', str(self.project),
            '--output', str(self.output)])
        self.assertEqual(code, 3)
        self.assertFalse(reply['success'])
        self.assertEqual(reply['run_id'], self.run_id)
        data = reply['data']
        self.assertEqual(data['status'], 'UNAVAILABLE')
        self.assertEqual(data['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertIs(data['executed'], False)
        self.assertIs(data['available'], False)
        self.assertIs(data['ok'], False)
        self.assertEqual(data['operation'], 'execute')
        self.assertEqual(reply['errors'][0]['code'], 'CONTROLLER_UNAVAILABLE')
        # No job registry, ledger or workspace is created by an unavailable
        # controller.
        execution = self.workspace / 'runs' / self.run_id / 'execution'
        self.assertFalse((execution / 'jobs').exists())
        self.assertFalse((execution / 'ledger.json').exists())

    def test_cancel_without_controller_returns_structured_unavailable_no_side_effect(self):
        code, reply = self.call_rtc([
            'cancel', '--plan-id', self.plan_id, '--run', self.run_id,
            '--project', str(self.project), '--output', str(self.output)])
        self.assertEqual(code, 3)
        self.assertFalse(reply['success'])
        data = reply['data']
        self.assertEqual(data['status'], 'UNAVAILABLE')
        self.assertEqual(data['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertIs(data['executed'], False)
        self.assertEqual(data['operation'], 'cancel')
        self.assertEqual(reply['errors'][0]['code'], 'CONTROLLER_UNAVAILABLE')

    def test_execute_and_cancel_send_only_closed_request_fields_to_controller(self):
        job_reply = {
            'schema_version': 1, 'controller': 'rtc-recipe-jobs-library',
            'job_id': 'job-' + '1' * 32, 'run_id': self.run_id,
            'plan_id': self.plan_id, 'status': 'COMPLETED', 'code': None,
            'ok': True, 'executed': False, 'executed_real': False,
            'simulated': True, 'synthetic': False, 'backend': 'docker',
            'finding_ids': ['FIND-001'], 'associations': [],
            'recipe_version': 1, 'recipe_commands_digest': 'b' * 64,
            'workspace_cleanup': 'CLEAN',
        }
        with _OneShotController(
                lambda data: _controller_v2_reply(data, **job_reply),
                str(self.root)) as server:
            out = io.StringIO()
            code = rtc.main([
                'execute', '--plan-id', self.plan_id, '--finding-id', 'FIND-001',
                '--run', self.run_id, '--project', str(self.project),
                '--output', str(self.output), '--endpoint', server.path],
                stdout=out)
            self.assertEqual(code, 0, out.getvalue())
            reply = json.loads(out.getvalue())
            self.assertTrue(reply['success'])
            self.assertEqual(reply['data']['job_id'], job_reply['job_id'])
            request = json.loads(server.received[0].decode('utf-8'))
            self.assertEqual(request.pop('request_id')[:4], 'req-')
            self.assertEqual(request, {
                'schema_version': 2, 'operation': 'execute',
                'plan_id': self.plan_id, 'finding_id': 'FIND-001',
                'run_id': self.run_id})
            self.assertEqual(set(request), {
                'schema_version', 'operation', 'plan_id', 'finding_id',
                'run_id'})
            for forbidden in ('command', 'principal', 'grant', 'environment',
                              'context', 'endpoint', 'executor'):
                self.assertNotIn(forbidden, request)
        self.assertEqual(server.errors, [])
        cancel_reply = {
            'schema_version': 1, 'ok': True, 'status': 'CANCELED',
            'code': 'CANCELED', 'executed': False, 'job_id': job_reply['job_id'],
        }
        with _OneShotController(
                lambda data: _controller_v2_reply(data, **cancel_reply),
                str(self.root)) as server:
            out = io.StringIO()
            code = rtc.main([
                'cancel', '--plan-id', self.plan_id, '--run', self.run_id,
                '--project', str(self.project), '--output', str(self.output),
                '--endpoint', server.path], stdout=out)
            self.assertEqual(code, 0, out.getvalue())
            reply = json.loads(out.getvalue())
            self.assertTrue(reply['success'])
            self.assertEqual(reply['data']['status'], 'CANCELED')
            request = json.loads(server.received[0].decode('utf-8'))
            self.assertEqual(request.pop('request_id')[:4], 'req-')
            self.assertEqual(request, {
                'schema_version': 2, 'operation': 'cancel',
                'plan_id': self.plan_id, 'run_id': self.run_id})
            self.assertEqual(set(request), {
                'schema_version', 'operation', 'plan_id', 'run_id'})
        self.assertEqual(server.errors, [])

    def test_execute_still_requires_finding_id_and_never_imports_docker(self):
        out = io.StringIO()
        code = rtc.main(['execute', '--run', self.run_id,
                         '--plan-id', self.plan_id], stdout=out)
        self.assertEqual(code, rtc.EXIT_INPUT)
        reply = json.loads(out.getvalue())
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_execute_disconnect_after_send_is_unknown_and_submits_once(self):
        with _OneShotController(b'', str(self.root)) as server:
            out = io.StringIO()
            code = rtc.main([
                'execute', '--plan-id', self.plan_id,
                '--finding-id', 'FIND-001', '--run', self.run_id,
                '--project', str(self.project), '--output', str(self.output),
                '--endpoint', server.path], stdout=out)
        self.assertEqual(code, rtc.EXIT_STATE)
        reply = json.loads(out.getvalue())
        self.assertFalse(reply['success'])
        data = reply['data']
        self.assertEqual(data['status'], 'UNKNOWN')
        self.assertEqual(data['code'], 'CONTROLLER_RESULT_UNKNOWN')
        self.assertIsNone(data['executed'])
        self.assertTrue(data['reconciliation_required'])
        self.assertFalse(data['reconciled'])
        self.assertEqual(reply['errors'][0]['code'], 'EXECUTION_STATUS_UNKNOWN')
        self.assertEqual(len(server.received), 1)
        request = json.loads(server.received[0].decode('utf-8'))
        self.assertEqual(request['schema_version'], 2)
        self.assertEqual(request['operation'], 'execute')
        self.assertEqual(request['finding_id'], 'FIND-001')
        self.assertEqual(request['run_id'], self.run_id)

    def test_execute_mismatched_or_incomplete_reply_is_never_final_success(self):
        mismatches = {
            'operation': lambda response: response.update(operation='cancel'),
            'run': lambda response: response.update(run_id='20261220-171799'),
            'plan': lambda response: response.update(plan_id='b' * 64),
            'finding': lambda response: response.update(
                finding_ids=['FIND-OTHER']),
            'missing-request-id': lambda response: response.pop('request_id'),
        }
        for label, mutate in mismatches.items():
            with self.subTest(label=label):
                def reply(data, mutate=mutate):
                    response = json.loads(_controller_v2_reply(
                        data, status='COMPLETED', ok=True, executed=True))
                    mutate(response)
                    return (json.dumps(response, sort_keys=True) + '\n').encode()
                with _OneShotController(reply, str(self.root)) as server:
                    out = io.StringIO()
                    code = rtc.main([
                        'execute', '--plan-id', self.plan_id,
                        '--finding-id', 'FIND-001', '--run', self.run_id,
                        '--project', str(self.project),
                        '--output', str(self.output),
                        '--endpoint', server.path], stdout=out)
                self.assertEqual(code, rtc.EXIT_STATE)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload['success'])
                self.assertEqual(payload['data']['status'], 'UNKNOWN')
                self.assertIsNone(payload['data']['executed'])
                self.assertTrue(
                    payload['data']['reconciliation_required'])
                self.assertFalse(payload['data']['reconciled'])
                self.assertEqual(
                    payload['errors'][0]['code'],
                    'EXECUTION_STATUS_UNKNOWN')
                self.assertEqual(len(server.received), 1)
                self.assertNotIn('COMPLETED', payload['data']['status'])

class TrustedClockExecutionTests(JobsTestBase):
    def test_missing_clock_is_rejected_at_configuration(self):
        run = self.run_harness(issue=False)
        with self.assertRaises(ej.JobsError) as caught:
            run.jobs(clock=None)
        self.assertEqual(caught.exception.code, 'INVALID_CONFIGURATION')

    def test_invalid_or_failing_clock_grants_no_work(self):
        bad_clocks = [
            lambda: (_ for _ in ()).throw(RuntimeError('clock unavailable')),
            lambda: True,
            lambda: -1,
            lambda: '1700000000',
            lambda: 2 ** 63,
        ]
        for index, bad in enumerate(bad_clocks):
            with self.subTest(index=index):
                run = self.run_harness(run_id=f'20261220-1313{index:02d}')
                manager = run.jobs(clock=bad)
                job = run.submit(manager)
                self.assertEqual(job.status, 'BLOCKED')
                self.assertEqual(job.code, 'CLOCK_UNAVAILABLE')
                self.assertFalse(job.ok)
                self.assertIsNone(job.lease_id)
                self.assertEqual(run.build_fake.prepare_count, 0)
                self.assertEqual(run.build_fake.run_count, 0)
                self.assertEqual(run.test_fake.prepare_count, 0)
                self.assertEqual(run.test_fake.run_count, 0)
                self.assertFalse(os.path.lexists(run.ledger_path))

    def test_preparation_crossing_deadline_starts_nothing(self):
        run = self.run_harness(issue=False)
        run.issue(expires_at=NOW + 100_000)
        manager = run.jobs()
        original_prepare = run.build_fake.prepare

        def prepare(*args, **kwargs):
            prepared = original_prepare(*args, **kwargs)
            run.clock.now = NOW + 3600
            return prepared

        run.build_fake.prepare = prepare
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'BUDGET_EXHAUSTED')
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(job.attempts['total'], 0)
        self.assertEqual(
            run.authority.get_lease(job.lease_id)['status'], 'CANCELED')

    def test_build_crossing_deadline_prevents_test_start(self):
        run = self.run_harness(issue=False)
        run.issue(expires_at=NOW + 100_000)
        manager = run.jobs()
        run.build_fake.on_run = lambda _executor, _prepared: setattr(
            run.clock, 'now', NOW + 3600)
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'BUDGET_EXHAUSTED')
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(job.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(
            run.authority.get_lease(job.lease_id)['status'], 'CANCELED')

    def test_infrastructure_retry_does_not_start_after_deadline(self):
        run = self.run_harness(issue=False)
        run.issue(expires_at=NOW + 100_000)
        manager = run.jobs()
        run.build_fake.outcomes = ['CREATE_FAILED']
        run.build_fake.on_run = lambda _executor, _prepared: setattr(
            run.clock, 'now', NOW + 3600)
        job = run.submit(manager)
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(job.attempts['build'], 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertFalse(job.ok)

    def test_clock_failure_after_prepare_finishes_no_new_work(self):
        run = self.run_harness()
        manager = run.jobs()
        original_prepare = run.build_fake.prepare

        def prepare(*args, **kwargs):
            prepared = original_prepare(*args, **kwargs)
            run.clock.now = 'invalid-after-prepare'
            return prepared

        run.build_fake.prepare = prepare
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'CLOCK_UNAVAILABLE')
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(job.attempts['total'], 0)
        ledger = run.authority.get_lease(job.lease_id)
        self.assertEqual(ledger['status'], 'CANCELED')

    def test_clock_rollback_uses_ledger_high_water_not_extra_time(self):
        run = self.run_harness(issue=False)
        run.issue(expires_at=NOW + 100_000)
        manager = run.jobs()
        original_run_phase = manager._run_phase

        def run_phase(record, phase, *args, **kwargs):
            result = original_run_phase(record, phase, *args, **kwargs)
            if phase == 'build':
                run.clock.now = NOW + 100
            return result

        def finish_build_at_deadline(_executor, _prepared):
            run.clock.now = NOW + 3600

        manager._run_phase = run_phase
        run.build_fake.on_run = finish_build_at_deadline
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'BUDGET_EXHAUSTED')
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        ledger = manager._jobs[job.job_id].ledger.snapshot()
        self.assertTrue(ledger['clock_rollback_detected'])
        self.assertGreaterEqual(ledger['clock_rollback_events'], 1)
        self.assertEqual(ledger['last_trusted_at'], NOW + 3600)
        self.assertEqual(job.attempts['total'], 1)

    def test_submit_exception_removes_placeholder_and_returns_blocked(self):
        run = self.run_harness()
        manager = run.jobs()
        seen = []

        def crash(record, *args, **kwargs):
            seen.append(record)
            raise RuntimeError('injected internal execution failure')

        with mock.patch.object(manager, '_execute_new_job', side_effect=crash):
            reply = run.submit(manager)
        self.assertEqual(reply['status'], 'BLOCKED')
        self.assertEqual(reply['code'], 'INTERNAL_ERROR')
        self.assertTrue(seen)
        self.assertNotIn(seen[0].job_id, manager._jobs)
        self.assertTrue(seen[0].terminal)
        self.assertEqual(run.build_fake.run_count, 0)

    def test_finish_clock_failure_blocks_completed_build_from_test_phase(self):
        class FlippingClock:
            def __init__(self):
                self.fail_once = False

            def __call__(self):
                if self.fail_once:
                    self.fail_once = False
                    return None
                return NOW

        clock = FlippingClock()
        run = self.run_harness()
        manager = run.jobs(clock=clock)
        run.build_fake.on_run = lambda _executor, _prepared: setattr(
            clock, 'fail_once', True)
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'CLOCK_UNAVAILABLE')
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(job.attempts, {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(
            run.authority.get_lease(job.lease_id)['status'], 'CANCELED')

    def test_finish_clock_failure_suppresses_recoverable_retry(self):
        class FlippingClock:
            def __init__(self):
                self.fail_once = False

            def __call__(self):
                if self.fail_once:
                    self.fail_once = False
                    return None
                return NOW

        clock = FlippingClock()
        run = self.run_harness()
        manager = run.jobs(clock=clock)
        run.build_fake.outcomes = ['CREATE_FAILED']
        run.build_fake.on_run = lambda _executor, _prepared: setattr(
            clock, 'fail_once', True)
        job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'CLOCK_UNAVAILABLE')
        self.assertEqual(run.build_fake.prepare_count, 1)
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(job.attempts['build'], 1)
        self.assertEqual(run.test_fake.run_count, 0)
        self.assertEqual(
            run.authority.get_lease(job.lease_id)['status'], 'CANCELED')

    def test_docker_deadline_is_not_restarted_at_executor_entry(self):
        run = self.run_harness()
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        executor = manager._build_executor
        original_run = executor.run
        jumped = [False]

        def run_entry(prepared, **kwargs):
            if not jumped[0]:
                jumped[0] = True
                run.clock.now = NOW + 601
            return original_run(prepared, **kwargs)

        executor.run = run_entry
        job = run.submit(manager)
        self.assertTrue(jumped[0])
        self.assertEqual(job.status, 'TIMEOUT')
        self.assertEqual(job.code, 'TIMEOUT')
        self.assertEqual(runner.create_argvs, [])
        self.assertEqual(job.attempts['build'], 1)


class ProjectSlotExecutionTests(JobsTestBase):
    def _shared_run_pair(self, *, same_project=True):
        first = self.run_harness(run_id='20261220-171701')
        if same_project:
            project = None
        else:
            project = self.root / 'other-project'
            shutil.copytree(self.project, project)
        second = self.run_harness(
            run_id='20261220-171702', project=project)
        second.authority = first.authority
        second.issue()
        return first, second

    def test_two_managers_same_project_different_runs_only_one_active(self):
        first, second = self._shared_run_pair()
        entered = threading.Event()
        release = threading.Event()
        active = [0]
        peak = [0]
        active_lock = threading.Lock()

        def block_build(_executor, _prepared):
            with active_lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            entered.set()
            self.assertTrue(release.wait(5))
            with active_lock:
                active[0] -= 1

        first.build_fake.on_run = block_build
        first_manager = first.jobs()
        second_manager = second.jobs()
        box = {}

        def submit_first():
            try:
                box['job'] = first.submit(first_manager)
            except BaseException as exc:  # surfaced after joining the thread
                box['error'] = exc

        worker = threading.Thread(target=submit_first)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            denied = second.submit(second_manager)
            self.assertEqual(denied.status, 'BLOCKED')
            self.assertEqual(denied.code, 'PROJECT_SLOT_BUSY')
            self.assertFalse(denied.executed)
            self.assertIsNone(denied.job_id)
            self.assertEqual(second.build_fake.prepare_count, 0)
            self.assertEqual(second.build_fake.run_count, 0)
            self.assertEqual(second.test_fake.run_count, 0)
            slot = first.authority.get_project_slot(first.project_id)
            self.assertEqual(slot['state'], 'ACTIVE')
            self.assertEqual(slot['job_id'], next(iter(first_manager._jobs)))
            self.assertEqual(slot['run_id'], first.run_id)
        finally:
            release.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        if 'error' in box:
            raise box['error']
        self.assertEqual(box['job'].status, 'COMPLETED', box['job'].as_dict())
        self.assertEqual(peak[0], 1)
        slot = first.authority.get_project_slot(first.project_id)
        self.assertEqual(slot['state'], 'RELEASED')
        # The waiting run can proceed after the first one released its slot.
        allowed = second.submit(second_manager)
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())
        self.assertEqual(
            first.authority.get_project_slot(first.project_id)['generation'], 2)

    def test_different_projects_run_independently(self):
        first, second = self._shared_run_pair(same_project=False)
        self.assertNotEqual(first.project_id, second.project_id)
        entered = threading.Event()
        release = threading.Event()
        first.build_fake.on_run = lambda _executor, _prepared: (
            entered.set(), self.assertTrue(release.wait(5)))
        first_manager = first.jobs()
        second_manager = second.jobs()
        box = {}

        def submit_first():
            try:
                box['job'] = first.submit(first_manager)
            except BaseException as exc:
                box['error'] = exc

        worker = threading.Thread(target=submit_first)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            allowed = second.submit(second_manager)
            self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())
            self.assertEqual(
                first.authority.get_project_slot(first.project_id)['state'],
                'ACTIVE')
        finally:
            release.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        if 'error' in box:
            raise box['error']
        self.assertEqual(box['job'].status, 'COMPLETED', box['job'].as_dict())
        self.assertEqual(
            first.authority.get_project_slot(first.project_id)['state'],
            'RELEASED')

    def test_missing_trusted_project_slot_api_blocks_before_authorization(self):
        run = self.run_harness()
        real = run.authority

        class NoSlotAuthority:
            def __getattr__(self, name):
                if name in (
                        'acquire_project_slot', 'release_project_slot',
                        'get_project_slot'):
                    raise AttributeError(name)
                return getattr(real, name)

        job = run.submit(run.jobs(authority=NoSlotAuthority()))
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'PROJECT_SLOT_UNAVAILABLE')
        self.assertFalse(job.executed)
        self.assertIsNone(job.lease_id)
        self.assertEqual(run.build_fake.prepare_count, 0)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertFalse(os.path.lexists(run.ledger_path))

    def test_slot_acquisition_delay_rechecks_clock_before_authorization(self):
        run = self.run_harness(issue=False)
        run.issue()
        manager = run.jobs()
        original = run.authority.acquire_project_slot
        jumped = [False]

        def acquire(*args, **kwargs):
            slot = original(*args, **kwargs)
            if not jumped[0]:
                jumped[0] = True
                run.clock.now = NOW + 3601
            return slot

        run.authority.acquire_project_slot = acquire
        denied = run.submit(manager)
        self.assertTrue(jumped[0])
        self.assertNotEqual(denied.status, 'COMPLETED')
        self.assertIsNotNone(denied.code)
        self.assertEqual(run.build_fake.prepare_count, 0)
        self.assertEqual(run.build_fake.run_count, 0)
        backend_state = getattr(run.authority._backend, '_state', {})
        self.assertEqual(backend_state.get('consumed', {}), {})
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'],
            'RELEASED')
        # The unconsumed grant is still usable once the trusted clock is
        # normal again and the slot can be reacquired with a new generation.
        run.clock.now = NOW
        allowed = run.submit(run.jobs())
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())

    def test_unfinished_cleanup_holds_project_slot_until_reconciled(self):
        first, second = self._shared_run_pair()
        first.build_fake.outcomes = ['CLEANUP_PENDING']
        manager = first.jobs()
        job = first.submit(manager)
        self.assertEqual(job.status, 'CLEANUP_PENDING', job.as_dict())
        slot = first.authority.get_project_slot(first.project_id)
        self.assertEqual(slot['state'], 'ACTIVE')
        denied = second.submit(second.jobs())
        self.assertEqual(denied.status, 'BLOCKED')
        self.assertEqual(denied.code, 'PROJECT_SLOT_BUSY')
        reconciled = manager.reconcile(job.job_id)
        self.assertNotEqual(reconciled.status, 'CLEANUP_PENDING')
        self.assertEqual(
            first.authority.get_project_slot(first.project_id)['state'],
            'RELEASED')
        allowed = second.submit(second.jobs())
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())

    def test_failed_attempt_finalization_holds_slot_and_attempt_ownership(self):
        run = self.run_harness(run_id='20261220-171701')
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        with mock.patch.object(
                eb.BudgetLedger, 'finish_attempt',
                side_effect=OSError('injected ledger finalization failure')):
            job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED', job.as_dict())
        self.assertEqual(job.code, 'ATTEMPT_IN_PROGRESS')
        self.assertFalse(job.build['budget']['finalized'])
        slot = run.authority.get_project_slot(run.project_id)
        self.assertEqual(slot['state'], 'ACTIVE')
        attempt = run.authority.get_attempt(job.job_id)
        self.assertIsNotNone(attempt)
        self.assertNotEqual(attempt['state'], 'RECONCILED')
        ledger = manager._jobs[job.job_id].ledger.snapshot()
        self.assertIsNotNone(ledger['active_attempt'])
        self.assertTrue(
            os.path.lexists(journal_path := (
                run.run_dir / 'execution' / 'jobs'
                / (job.job_id + '.runtime.json'))))

    def test_cancelled_job_releases_project_slot_for_other_run(self):
        first, second = self._shared_run_pair()
        entered = threading.Event()
        release = threading.Event()
        first.build_fake.on_run = lambda _executor, _prepared: (
            entered.set(), self.assertTrue(release.wait(5)))
        manager = first.jobs()
        box = {}

        def submit_first():
            try:
                box['job'] = first.submit(manager)
            except BaseException as exc:
                box['error'] = exc

        worker = threading.Thread(target=submit_first)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            job_id = next(iter(manager._jobs))
            manager.cancel(job_id)
            self.assertEqual(
                first.authority.get_project_slot(first.project_id)['state'],
                'ACTIVE')
        finally:
            release.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        if 'error' in box:
            raise box['error']
        self.assertEqual(box['job'].status, 'CANCELLED', box['job'].as_dict())
        self.assertEqual(
            first.authority.get_project_slot(first.project_id)['state'],
            'RELEASED')
        allowed = second.submit(second.jobs())
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())

    def test_stale_generation_holder_cannot_release_new_project_slot(self):
        run = self.run_harness(run_id='20261220-171703')
        manager = run.jobs()
        job = run.submit(manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        old_record = manager._jobs[job.job_id]
        old = run.authority.get_project_slot(run.project_id)
        self.assertEqual(old['state'], 'RELEASED')
        new_holder = 'slot-' + 'f' * 32
        new_job = 'job-' + 'e' * 32
        acquired = run.authority.acquire_project_slot(
            run.project_id, holder_token=new_holder, job_id=new_job,
            run_id='20261220-171704', plan_id=run.plan_id)
        self.assertEqual(acquired['generation'], old['generation'] + 1)
        self.assertFalse(manager._release_project_slot(old_record))
        current = run.authority.get_project_slot(run.project_id)
        self.assertEqual(current['state'], 'ACTIVE')
        self.assertEqual(current['holder_token'], new_holder)
        self.assertEqual(current['generation'], acquired['generation'])
        run.authority.release_project_slot(
            run.project_id, holder_token=new_holder,
            generation=acquired['generation'])
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'], 'RELEASED')


class JournalFailureFinalizationTests(JobsTestBase):
    def test_building_journal_failure_finalizes_and_wakes_waiters(self):
        run = self.run_harness(run_id='20261220-171701')
        manager = run.jobs()
        original = ej._journal.write_journal
        entered = threading.Event()
        release = threading.Event()

        def fail_building(run_dir, job_id, *, state, **kwargs):
            if state == 'BUILDING':
                entered.set()
                self.assertTrue(release.wait(5))
                raise OSError('injected BUILDING journal failure')
            return original(run_dir, job_id, state=state, **kwargs)

        results = {}
        errors = []
        second_started = threading.Event()

        def submit(slot):
            if slot == 1:
                second_started.set()
            try:
                results[slot] = run.submit(manager)
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.object(
                ej._journal, 'write_journal', side_effect=fail_building):
            first_thread = threading.Thread(target=submit, args=(0,))
            second_thread = threading.Thread(target=submit, args=(1,))
            first_thread.start()
            try:
                self.assertTrue(entered.wait(5))
                second_thread.start()
                self.assertTrue(second_started.wait(5))
                second_thread.join(0.1)
                self.assertTrue(second_thread.is_alive())
            finally:
                release.set()
                first_thread.join(5)
                if second_thread.ident is not None:
                    second_thread.join(5)
        self.assertFalse(first_thread.is_alive())
        self.assertFalse(second_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(set(results), {0, 1})
        for result in results.values():
            self.assertEqual(result.status, 'BLOCKED')
            self.assertEqual(result.code, 'RECOVERY_JOURNAL_UNAVAILABLE')
            self.assertFalse(result.ok)
        record = manager._jobs[next(iter(results.values())).job_id]
        self.assertTrue(record.terminal)
        self.assertEqual(record.gaps[-1]['code'], 'RECOVERY_JOURNAL_UNAVAILABLE')
        self.assertEqual(run.build_fake.prepare_count, 0)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(
            run.authority.get_lease(record.lease_id)['status'], 'CANCELED')
        ledger = eb.BudgetLedger.load(
            run.run_dir, workspace_root=run.workspace).snapshot()
        self.assertEqual(ledger['status'], 'CANCELED')
        self.assertIsNone(ledger['active_attempt'])
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'],
            'RELEASED')
        self.assertFalse(
            (run.run_dir / 'execution' / 'jobs'
             / (record.job_id + '.runtime.json')).exists())

    def test_testing_journal_failure_after_build_marks_terminal_blocked(self):
        run = self.run_harness(run_id='20261220-171702')
        manager = run.jobs()
        original = ej._journal.write_journal

        def fail_testing(run_dir, job_id, *, state, **kwargs):
            if state == 'TESTING':
                raise OSError('injected TESTING journal failure')
            return original(run_dir, job_id, state=state, **kwargs)

        with mock.patch.object(
                ej._journal, 'write_journal', side_effect=fail_testing):
            job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'RECOVERY_JOURNAL_UNAVAILABLE')
        self.assertEqual(run.build_fake.run_count, 1)
        self.assertEqual(run.test_fake.prepare_count, 0)
        self.assertEqual(run.test_fake.run_count, 0)
        record = manager._jobs[job.job_id]
        self.assertTrue(record.terminal)
        self.assertEqual(
            run.authority.get_lease(record.lease_id)['status'], 'CANCELED')
        ledger = eb.BudgetLedger.load(
            run.run_dir, workspace_root=run.workspace).snapshot()
        self.assertEqual(ledger['status'], 'CANCELED')
        self.assertIsNone(ledger['active_attempt'])
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'],
            'RELEASED')
        self.assertFalse(
            (run.run_dir / 'execution' / 'jobs'
             / (job.job_id + '.runtime.json')).exists())

    def test_building_journal_failure_with_pending_cleanup_keeps_ownership(self):
        run = self.run_harness(run_id='20261220-171703')
        runner = FakeDockerCliRunner()
        manager = run.jobs(build_executor=None, test_executor=None,
                           runner=runner)
        original = ej._journal.write_journal

        def fail_building(run_dir, job_id, *, state, **kwargs):
            if state == 'BUILDING':
                raise OSError('injected BUILDING journal failure')
            return original(run_dir, job_id, state=state, **kwargs)

        with mock.patch.object(
                ej._journal, 'write_journal', side_effect=fail_building), \
                mock.patch.object(
                    ej._workspace.BuildWorkspace, 'cleanup',
                    return_value='CLEANUP_PENDING'):
            job = run.submit(manager)
        self.assertEqual(job.status, 'CLEANUP_PENDING')
        self.assertEqual(job.code, 'RECOVERY_JOURNAL_UNAVAILABLE')
        record = manager._jobs[job.job_id]
        self.assertTrue(record.terminal)
        self.assertEqual(record.workspace_cleanup, 'CLEANUP_PENDING')
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'], 'ACTIVE')
        self.assertTrue(
            (run.run_dir / 'execution' / 'jobs'
             / (job.job_id + '.runtime.json')).exists())
        reconciled = manager.reconcile(job.job_id)
        self.assertEqual(reconciled.status, 'BLOCKED')
        self.assertEqual(reconciled.code, 'RECOVERY_JOURNAL_UNAVAILABLE')
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'],
            'RELEASED')

    def test_preparing_journal_failure_keeps_existing_fast_denial(self):
        run = self.run_harness(run_id='20261220-171704')
        manager = run.jobs()

        def fail_all(*args, **kwargs):
            raise OSError('injected PREPARING journal failure')

        with mock.patch.object(
                ej._journal, 'write_journal', side_effect=fail_all):
            job = run.submit(manager)
        self.assertEqual(job.status, 'BLOCKED')
        self.assertEqual(job.code, 'RECOVERY_JOURNAL_UNAVAILABLE')
        self.assertEqual(manager._jobs, {})
        self.assertEqual(run.build_fake.prepare_count, 0)
        self.assertEqual(run.build_fake.run_count, 0)
        self.assertEqual(
            run.authority.get_project_slot(run.project_id)['state'],
            'RELEASED')


if __name__ == '__main__':
    unittest.main()

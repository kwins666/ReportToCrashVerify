"""Offline contract tests for approved CMake/CTest recipes and shared jobs.

Real Docker, network access, host builds and external targets are **NOT_RUN**.
Every execution boundary below is an in-process fake; approval uses the real
in-memory controller-side ``ApprovalAuthority`` with a fake clock.  The pilot
project source is only copied/read as data and never configured, compiled or
executed by these tests or by the library under test.
"""

import copy
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_budget as eb
import execution_jobs as ej
import execution_plan as ep
import policy
import run_store
import source_snapshot as ss
from tools.controller.approval import ApprovalAuthority, InMemoryApprovalBackend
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
                 write_run_files=True):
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

        # Different build configuration under the same plan/source/profile
        # produces a different job identity and therefore never hits the
        # completed cached result.
        debug_context = {
            'build_config': {'generator': 'Ninja', 'configuration': 'Debug'},
        }
        debug_id = manager.job_id_for(run.plan_id, context=debug_context)
        self.assertNotEqual(debug_id, baseline_id)
        blocked_other = run.submit(manager, finding_ids=('FIND-002',),
                                   context=debug_context)
        self.assertNotEqual(blocked_other.job_id, first.job_id)
        self.assertNotEqual(blocked_other.status, 'COMPLETED')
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
        changed_job = changed_run.submit(
            changed_manager, context=debug_context)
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

if __name__ == '__main__':
    unittest.main()

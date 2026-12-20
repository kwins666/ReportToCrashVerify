"""Contract tests for bounded execution profiles and the cumulative ledger.

All tests are offline: they use temporary directories, fake integer clocks,
canonical plans/grants/leases and injected YAML fixtures.  No Docker client,
network call or external process is involved.
"""

import copy
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_budget as eb
import execution_plan as ep
import execution_policy as xp
import policy
import run_store
import state


NOW = 1_700_000_000
PRINCIPAL = 'alice'
PROJECT_ID = 'a' * 64
RUN_ID = '20261219-121212'
SOURCE_SHA256 = 'sha256:' + '1' * 64
IMAGE_DIGEST = 'sha256:' + '2' * 64
GIB = 1024 ** 3
MIB = 1024 ** 2


def fixed_tiers():
    return {
        'quick': {
            'cpu_count': 2,
            'memory_bytes': 4 * GIB,
            'max_duration_seconds': 15 * 60,
            'build_retries': 1,
            'test_retries': 1,
        },
        'standard': {
            'cpu_count': 4,
            'memory_bytes': 8 * GIB,
            'max_duration_seconds': 60 * 60,
            'build_retries': 2,
            'test_retries': 2,
        },
        'deep': {
            'cpu_count': 8,
            'memory_bytes': 16 * GIB,
            'max_duration_seconds': 180 * 60,
            'build_retries': 3,
            'test_retries': 3,
        },
    }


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


def resolved(profile='standard', **kwargs):
    kwargs.setdefault('admin_max', admin_policy())
    kwargs.setdefault('host_capacity', host_capacity())
    return eb.effective_limits(profile, **kwargs)


def sample_plan(profile='standard', **overrides):
    limits = dict(fixed_tiers()[profile])
    if 'limits' in overrides:
        limits.update(overrides.pop('limits'))
    plan = {
        'schema_version': 1,
        'project_id': PROJECT_ID,
        'run_id': RUN_ID,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': {'os': 'linux', 'architecture': 'amd64'},
        'recipe_id': 'ctest-approved-v1',
        'test_ids': ['example-unit'],
        'profiles': [profile],
        'limits': limits,
        'policy_version': ep.POLICY_VERSION,
    }
    plan.update(overrides)
    return plan


def sample_lease(plan, *, lease_id='lease-001', grant_id='grant-001',
                 issued_at=NOW, expires_at=NOW + 20 * 60 * 60):
    grant = xp.create_grant(
        plan, grant_id=grant_id, principal=PRINCIPAL,
        actions=('build', 'test'), issued_at=issued_at,
        expires_at=expires_at)
    return xp.create_lease(grant, lease_id=lease_id, issued_at=issued_at)


def make_run(testcase):
    temp = tempfile.TemporaryDirectory()
    testcase.addCleanup(temp.cleanup)
    root = Path(temp.name)
    project = root / 'project'
    project.mkdir()
    workspace = root / 'workspace'
    workspace.mkdir()
    run_dir = workspace / 'runs' / RUN_ID
    run_dir.mkdir(parents=True)
    return project, workspace, run_dir


def open_ledger(run_dir, workspace, *, plan=None, lease=None, limits=None,
                now=NOW):
    plan = sample_plan() if plan is None else plan
    lease = sample_lease(plan) if lease is None else lease
    limits = resolved('standard') if limits is None else limits
    return eb.BudgetLedger.open_lease(
        run_dir, workspace_root=workspace, plan=plan, lease=lease,
        limits=limits, now=now)


class ExecutionConfigTests(unittest.TestCase):
    def test_bundled_config_pins_fixed_three_tiers(self):
        config = eb.load_config()
        self.assertEqual(config['schema_version'], 1)
        self.assertEqual(config['policy_version'], ep.POLICY_VERSION)
        self.assertEqual(config['default_profile'], 'standard')
        self.assertEqual(config['tiers'], fixed_tiers())
        self.assertEqual(set(config), {
            'schema_version', 'policy_version', 'default_profile', 'tiers'})
        self.assertEqual(config['tiers']['quick']['max_duration_seconds'], 900)
        self.assertEqual(config['tiers']['standard']['memory_bytes'], 8 * GIB)
        self.assertEqual(config['tiers']['deep']['build_retries'], 3)

    def test_bundled_yaml_is_preferences_only_and_load_is_independent(self):
        config_path = ROOT / 'skills/report-to-crash-verify/config/execution.yaml'
        raw = policy.load_yaml_document(config_path)
        self.assertEqual(set(raw), {
            'schema_version', 'policy_version', 'default_profile', 'tiers'})
        for forbidden in ('grants', 'grant', 'permissions', 'approval',
                          'approved', 'auto_approve', 'authorized',
                          'principal', 'commands'):
            self.assertNotIn(forbidden, raw)
        first = eb.load_config()
        first['tiers']['quick']['cpu_count'] = 999
        self.assertEqual(eb.load_config()['tiers']['quick']['cpu_count'], 2)
        # The legacy v0.2 defaults remain untouched and separate.
        legacy = policy.load_config()
        self.assertEqual(legacy['budgets']['max_duration'], 1800)
        self.assertNotIn('tiers', legacy)

    def test_unknown_or_widened_config_fields_are_rejected(self):
        good = json.loads(json.dumps(eb.load_config()))
        mutations = []
        item = copy.deepcopy(good)
        item['permissions'] = {'build': True}
        mutations.append(item)
        item = copy.deepcopy(good)
        item['tiers']['quick']['cpu_count'] = 4
        mutations.append(item)
        item = copy.deepcopy(good)
        del item['tiers']['deep']
        mutations.append(item)
        item = copy.deepcopy(good)
        item['tiers']['quick']['cpu_count'] = True
        mutations.append(item)
        item = copy.deepcopy(good)
        item['tiers']['quick']['memory_bytes'] = '4GiB'
        mutations.append(item)
        item = copy.deepcopy(good)
        item['schema_version'] = True
        mutations.append(item)
        for index, candidate in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.validate_config(candidate)
                self.assertEqual(caught.exception.code, 'CONFIG_INVALID')

    def test_duplicate_and_tagged_yaml_execution_config_is_rejected(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for index, text in enumerate((
            'schema_version: 1\nschema_version: 1\n',
            'schema_version: !!python/object/apply:os.system [true]\n',
        )):
            path = Path(temp.name) / ('bad-%d.yaml' % index)
            path.write_text(text, encoding='utf-8')
            with self.subTest(index=index):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.load_config(path)
                self.assertEqual(caught.exception.code, 'CONFIG_INVALID')


class EffectiveLimitTests(unittest.TestCase):
    def test_profiles_equal_the_fixed_tier_when_other_layers_are_higher(self):
        for profile, expected in fixed_tiers().items():
            with self.subTest(profile=profile):
                limits = resolved(profile)
                self.assertEqual(limits.profile, profile)
                self.assertEqual(limits.budget(), expected)
                self.assertEqual(limits.seconds, expected['max_duration_seconds'])
                self.assertEqual(limits.cpu_count, expected['cpu_count'])
                self.assertEqual(limits.max_processes, 128)
                self.assertEqual(limits.temp_disk_bytes, 20 * GIB)
                self.assertEqual(limits.log_bytes, 100 * MIB)
                self.assertEqual(limits.artifact_bytes, 500 * MIB)
                self.assertEqual(limits.step_timeout_seconds, 600)

    def test_user_hard_cap_lowers_only_the_requested_fields(self):
        limits = resolved('standard', user_seconds=1800,
                          user_hard_caps={'memory_bytes': 2 * GIB,
                                          'test_retries': 0})
        self.assertEqual(limits.seconds, 1800)
        self.assertEqual(limits.memory_bytes, 2 * GIB)
        self.assertEqual(limits.test_retries, 0)
        self.assertEqual(limits.cpu_count, 4)
        self.assertEqual(limits.build_retries, 2)
        # The documented convenience alias is the same operation.
        self.assertEqual(
            eb.limits('standard', user_seconds=1800,
                      admin_max=admin_policy(),
                      host_capacity=host_capacity()).seconds, 1800)

    def test_admin_maximum_caps_tier_and_extended_limits(self):
        limits = resolved(
            'deep',
            admin_max=admin_policy(
                cpu_count=3, memory_bytes=6 * GIB, max_duration_seconds=2400,
                build_retries=1, test_retries=0, max_processes=40,
                temp_disk_bytes=2 * GIB, log_bytes=4 * MIB,
                artifact_bytes=8 * MIB, step_timeout_seconds=90))
        self.assertEqual(limits.cpu_count, 3)
        self.assertEqual(limits.memory_bytes, 6 * GIB)
        self.assertEqual(limits.seconds, 2400)
        self.assertEqual(limits.build_retries, 1)
        self.assertEqual(limits.test_retries, 0)
        self.assertEqual(limits.max_processes, 40)
        self.assertEqual(limits.temp_disk_bytes, 2 * GIB)
        self.assertEqual(limits.log_bytes, 4 * MIB)
        self.assertEqual(limits.artifact_bytes, 8 * MIB)
        self.assertEqual(limits.step_timeout_seconds, 90)

    def test_verified_host_capacity_lowers_resources_and_disk(self):
        limits = resolved(
            'deep',
            host_capacity=host_capacity(
                cpu_count=2, memory_bytes=3 * GIB, max_processes=32,
                temp_disk_bytes=512 * MIB, step_timeout_seconds=45))
        self.assertEqual(limits.cpu_count, 2)
        self.assertEqual(limits.memory_bytes, 3 * GIB)
        self.assertEqual(limits.max_processes, 32)
        self.assertEqual(limits.temp_disk_bytes, 512 * MIB)
        self.assertEqual(limits.step_timeout_seconds, 45)
        self.assertEqual(limits.log_bytes, 100 * MIB)
        self.assertEqual(limits.seconds, 3 * 60 * 60)

    def test_each_field_takes_the_minimum_of_all_four_layers(self):
        admin = admin_policy(max_processes=64, log_bytes=9 * MIB)
        host = host_capacity(max_processes=48, log_bytes=3 * MIB,
                             artifact_bytes=4 * MIB)
        user = {'max_processes': 20, 'log_bytes': 30 * MIB,
                'artifact_bytes': 6 * MIB, 'cpu_count': 7}
        limits = resolved('standard', admin_max=admin, host_capacity=host,
                          user_hard_caps=user)
        self.assertEqual(limits.cpu_count, 4)          # tier wins
        self.assertEqual(limits.max_processes, 20)     # user wins
        self.assertEqual(limits.log_bytes, 3 * MIB)    # host wins
        self.assertEqual(limits.artifact_bytes, 4 * MIB)  # host wins
        self.assertEqual(limits.test_retries, 2)       # tier wins

    def test_user_seconds_alias_cannot_duplicate_the_explicit_user_cap(self):
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            resolved('standard', user_seconds=1800,
                     user_hard_caps={'max_duration_seconds': 1800})
        self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
        limits = resolved('standard', user_seconds=1800)
        self.assertEqual(limits.seconds, 1800)

    def test_missing_extended_admin_limits_block_with_named_gaps(self):
        for field in ('max_processes', 'temp_disk_bytes', 'log_bytes',
                      'artifact_bytes', 'step_timeout_seconds', 'cpu_count'):
            with self.subTest(field=field):
                admin = admin_policy()
                del admin[field]
                result = eb.check_limits(
                    'standard', admin_max=admin,
                    host_capacity=host_capacity())
                self.assertEqual(result['status'], 'BLOCKED')
                self.assertIsNone(result['limits'])
                self.assertIn(
                    {'code': 'MISSING_LIMIT', 'field': field},
                    result['gaps'])
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.effective_limits('standard', admin_max=admin,
                                        host_capacity=host_capacity())
                self.assertEqual(caught.exception.code, 'LIMITS_BLOCKED')
                self.assertIn({'code': 'MISSING_LIMIT', 'field': field},
                              caught.exception.gaps)

    def test_missing_admin_policy_blocks_all_required_fields(self):
        result = eb.check_limits('quick', admin_max=None,
                                 host_capacity=host_capacity())
        self.assertEqual(result['status'], 'BLOCKED')
        fields = {gap['field'] for gap in result['gaps']
                  if gap['code'] == 'MISSING_LIMIT'}
        self.assertEqual(fields, set(eb.ALL_LIMIT_KEYS))

    def test_unknown_or_unverified_host_capability_blocks(self):
        cases = (
            (None, 'HOST_CAPACITY_UNVERIFIED', 'host_capacity'),
            (host_capacity(verified=False), 'HOST_CAPACITY_UNVERIFIED',
             'host_capacity'),
            ({k: v for k, v in host_capacity().items() if k != 'verified'},
             'HOST_CAPACITY_UNVERIFIED', 'host_capacity'),
            (host_capacity(cpu_count=None), 'HOST_CAPACITY_UNKNOWN',
             'cpu_count'),
            ({k: v for k, v in host_capacity().items() if k != 'memory_bytes'},
             'HOST_CAPACITY_UNKNOWN', 'memory_bytes'),
            ({k: v for k, v in host_capacity().items() if k != 'max_processes'},
             'HOST_CAPACITY_UNKNOWN', 'max_processes'),
            (host_capacity(temp_disk_bytes=None), 'HOST_CAPACITY_UNKNOWN',
             'temp_disk_bytes'),
        )
        for host, code, field in cases:
            with self.subTest(code=code, field=field):
                result = eb.check_limits('standard', admin_max=admin_policy(),
                                         host_capacity=host)
                self.assertEqual(result['status'], 'BLOCKED')
                self.assertIn({'code': code, 'field': field}, result['gaps'])
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.effective_limits('standard', admin_max=admin_policy(),
                                        host_capacity=host)
                self.assertEqual(caught.exception.code, 'LIMITS_BLOCKED')

    def test_unknown_profile_and_unknown_limit_fields_are_rejected(self):
        for profile in ('fast', 'STANDARD', '', None, True, 1):
            with self.subTest(profile=profile):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.check_limits(profile, admin_max=admin_policy(),
                                    host_capacity=host_capacity())
                self.assertEqual(caught.exception.code, 'INVALID_PROFILE')
        for layer in ('admin_max', 'user_hard_caps', 'host_capacity'):
            kwargs = {'admin_max': admin_policy(),
                      'host_capacity': host_capacity()}
            marker = 'extra_field' if layer != 'host_capacity' else 'gpu_count'
            kwargs[layer] = dict(kwargs.get(layer, {}))
            if kwargs[layer] is None:
                kwargs[layer] = {}
            kwargs[layer][marker] = 1
            if layer == 'host_capacity':
                kwargs[layer]['verified'] = True
            with self.subTest(layer=layer):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.check_limits('standard', **kwargs)
                self.assertEqual(caught.exception.code, 'INVALID_LIMIT')

    def test_boolean_floats_strings_and_zero_are_not_integers(self):
        bad_values = (True, False, 1.0, 1.5, '60', None, [1], {'value': 1})
        for field in eb.ALL_LIMIT_KEYS:
            minimum = 1 if field in eb.POSITIVE_LIMIT_KEYS else 0
            for value in bad_values + (0,) if minimum == 1 else bad_values + (-1,):
                with self.subTest(layer='admin', field=field, value=value):
                    with self.assertRaises(eb.ExecutionBudgetError) as caught:
                        eb.check_limits(
                            'standard',
                            admin_max=admin_policy(**{field: value}),
                            host_capacity=host_capacity())
                    self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
                if field != 'max_duration_seconds':
                    with self.subTest(layer='user', field=field, value=value):
                        with self.assertRaises(eb.ExecutionBudgetError) as caught:
                            eb.check_limits(
                                'standard', admin_max=admin_policy(),
                                host_capacity=host_capacity(),
                                user_hard_caps={field: value})
                        self.assertEqual(caught.exception.code,
                                         'INVALID_LIMIT')
        for value in (True, False, 1.0, '1800', 0, -1):
            with self.subTest(user_seconds=value):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.effective_limits('standard', admin_max=admin_policy(),
                                        host_capacity=host_capacity(),
                                        user_seconds=value)
                self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
        for field in ('cpu_count', 'memory_bytes', 'max_processes',
                      'temp_disk_bytes', 'step_timeout_seconds'):
            for value in (True, False, 1.0, '60', 0, -1):
                with self.subTest(host_field=field, value=value):
                    with self.assertRaises(eb.ExecutionBudgetError) as caught:
                        eb.check_limits(
                            'standard', admin_max=admin_policy(),
                            host_capacity=host_capacity(**{field: value}))
                    self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.check_limits('standard', admin_max=admin_policy(),
                            host_capacity=host_capacity(verified=1))
        self.assertEqual(caught.exception.code, 'INVALID_LIMIT')

    def test_narrowing_is_allowed_and_widening_requires_new_approval(self):
        current = resolved('deep')
        narrowed = eb.narrow_limits(
            current, {'cpu_count': 2, 'max_processes': 16,
                      'temp_disk_bytes': GIB, 'max_duration_seconds': 600})
        self.assertEqual(narrowed.cpu_count, 2)
        self.assertEqual(narrowed.max_processes, 16)
        self.assertEqual(narrowed.temp_disk_bytes, GIB)
        self.assertEqual(narrowed.seconds, 600)
        self.assertEqual(narrowed.memory_bytes, current.memory_bytes)
        self.assertEqual(current.cpu_count, 8)
        for proposed in ({'cpu_count': 3, 'max_duration_seconds': 1200},
                         {'log_bytes': 101 * MIB},
                         {'build_retries': 4}, {'test_retries': 4}):
            with self.subTest(proposed=proposed):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.narrow_limits(narrowed, proposed)
                self.assertEqual(caught.exception.code,
                                 'REAPPROVAL_REQUIRED')
        for bad in ({'cpu_count': True}, {'max_processes': 1.0},
                    {'max_duration_seconds': '600'}, {'unknown': 1}):
            with self.subTest(bad=bad):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.narrow_limits(current, bad)
                self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.narrow_limits(current, resolved('quick'))
        self.assertEqual(caught.exception.code, 'INVALID_PROFILE')


class LedgerOpeningTests(unittest.TestCase):
    def test_open_persists_first_lease_deadline_attempts_and_empty_usage(self):
        _, workspace, run_dir = make_run(self)
        plan = sample_plan()
        lease = sample_lease(plan)
        limits = resolved('standard', user_seconds=1800)
        ledger = open_ledger(run_dir, workspace, plan=plan, lease=lease,
                             limits=limits, now=NOW)
        expected_path = run_dir / 'execution' / 'ledger.json'
        self.assertEqual(run_store.execution_ledger_path(run_dir),
                         expected_path)
        self.assertTrue(expected_path.is_file())
        self.assertEqual(stat.S_IMODE(expected_path.lstat().st_mode), 0o600)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['schema_version'], 1)
        self.assertEqual(snapshot['run_id'], RUN_ID)
        self.assertEqual(snapshot['plan_digest'],
                         ep.plan_id(ep.validate_plan(plan)))
        self.assertEqual(snapshot['lease_id'], 'lease-001')
        self.assertEqual(snapshot['profile'], 'standard')
        self.assertEqual(snapshot['limits'], limits.as_dict())
        self.assertEqual(snapshot['status'], 'ACTIVE')
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['deadline_at'], NOW + 1800)
        self.assertEqual(snapshot['lease_issued_at'], NOW)
        self.assertEqual(snapshot['lease_expires_at'], NOW + 20 * 60 * 60)
        self.assertEqual(snapshot['last_trusted_at'], NOW)
        self.assertIsNone(snapshot['closed_at'])
        self.assertEqual(snapshot['elapsed_seconds'], 0)
        self.assertIs(snapshot['clock_rollback_detected'], False)
        self.assertEqual(snapshot['clock_rollback_events'], 0)
        self.assertEqual(snapshot['attempts'],
                         {'total': 0, 'build': 0, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 0, 'test': 0})
        self.assertEqual(snapshot['last_outcomes'],
                         {'build': None, 'test': None})
        self.assertIsNone(snapshot['active_attempt'])
        self.assertEqual(snapshot['usage'], {
            'cpu_seconds': 0, 'memory_byte_seconds': 0,
            'attempt_seconds': 0})
        self.assertEqual(json.loads(expected_path.read_text('utf-8')),
                         snapshot)
        self.assertEqual(ledger.remaining(now=NOW), 1800)
        self.assertEqual(ledger.elapsed(now=NOW), 0)
        self.assertTrue(ledger.can_start(NOW))
        reloaded = eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(reloaded.snapshot(), snapshot)

    def test_reopen_same_lease_preserves_first_start_and_deadline(self):
        _, workspace, run_dir = make_run(self)
        limits = resolved('standard', user_seconds=1800)
        open_ledger(run_dir, workspace, limits=limits, now=NOW)
        again = open_ledger(run_dir, workspace, limits=limits, now=NOW + 500)
        snapshot = again.snapshot()
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['deadline_at'], NOW + 1800)
        self.assertEqual(snapshot['last_trusted_at'], NOW + 500)
        self.assertEqual(snapshot['elapsed_seconds'], 500)
        self.assertEqual(snapshot['attempts'],
                         {'total': 0, 'build': 0, 'test': 0})
        self.assertEqual(again.remaining(now=NOW + 500), 1300)
        # Narrower resolved limits on restart may shrink, never widen.
        narrower = resolved('standard', user_seconds=1200,
                            user_hard_caps={'cpu_count': 2})
        shrunk = open_ledger(run_dir, workspace, limits=narrower,
                             now=NOW + 600)
        snapshot = shrunk.snapshot()
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['deadline_at'], NOW + 1200)
        self.assertEqual(snapshot['limits']['cpu_count'], 2)
        self.assertEqual(snapshot['elapsed_seconds'], 600)

    def test_open_with_different_lease_or_plan_conflicts_without_reset(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace,
                             limits=resolved('standard', user_seconds=1800))
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        before = run_store.execution_ledger_path(run_dir).read_bytes()
        plan = sample_plan()
        other_lease = sample_lease(plan, lease_id='lease-002',
                                   grant_id='grant-002')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, lease=other_lease, now=NOW + 20)
        self.assertEqual(caught.exception.code, 'LEDGER_CONFLICT')
        other_plan = sample_plan(image_digest='sha256:' + '3' * 64)
        plan_lease = sample_lease(other_plan, lease_id='lease-001',
                                  grant_id='grant-plan-2')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, plan=other_plan,
                        lease=plan_lease, now=NOW + 20)
        self.assertEqual(caught.exception.code, 'LEDGER_CONFLICT')
        self.assertEqual(run_store.execution_ledger_path(run_dir).read_bytes(),
                         before)
        # Reopening with wider limits is also rejected, not silently reset.
        wider = resolved('standard')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, limits=wider, now=NOW + 20)
        self.assertEqual(caught.exception.code, 'REAPPROVAL_REQUIRED')
        original = json.loads(before)
        rejected = json.loads(
            run_store.execution_ledger_path(run_dir).read_text('utf-8'))
        self.assertEqual(rejected['limits'], original['limits'])
        self.assertEqual(rejected['deadline_at'], original['deadline_at'])
        self.assertEqual(rejected['attempts'], original['attempts'])
        self.assertEqual(rejected['retries'], original['retries'])
        self.assertEqual(rejected['last_trusted_at'], NOW + 20)
        self.assertEqual(rejected['elapsed_seconds'], 20)

    def test_open_enforces_active_valid_lease_plan_and_scope_budget(self):
        cases = []
        plan = sample_plan()

        def add(name, code, mutate):
            cases.append((name, code, mutate))

        def tampered(plan_, lease_):
            bad = copy.deepcopy(lease_)
            bad['scope']['budget']['max_duration_seconds'] += 1
            return plan_, bad

        add('tampered', 'INVALID_LEASE', tampered)
        add('finished', 'LEASE_NOT_ACTIVE',
            lambda p, l: (p, xp.with_lease_status(l, xp.LEASE_FINISHED)))
        add('canceled', 'LEASE_NOT_ACTIVE',
            lambda p, l: (p, xp.with_lease_status(l, xp.LEASE_CANCELED)))
        short = sample_lease(sample_plan(), issued_at=NOW,
                             expires_at=NOW + 100, lease_id='lease-short',
                             grant_id='grant-short')
        cases.append(('expired', 'LEASE_EXPIRED', (NOW + 100, plan, short)))
        late = sample_lease(sample_plan(), issued_at=NOW + 10,
                            expires_at=NOW + 1000, lease_id='lease-late',
                            grant_id='grant-late')
        cases.append(('not-yet-valid', 'LEASE_NOT_YET_VALID',
                      (NOW, plan, late)))
        other_plan = sample_plan(image_digest='sha256:' + '3' * 64)
        other_lease = sample_lease(other_plan, lease_id='lease-other',
                                   grant_id='grant-other')
        cases.append(('plan-mismatch', 'LEASE_PLAN_MISMATCH',
                      (NOW, plan, other_lease)))
        tight_plan = sample_plan(limits={'max_duration_seconds': 1800})
        tight_lease = sample_lease(tight_plan, lease_id='lease-tight',
                                   grant_id='grant-tight')
        cases.append(('effective-wider-than-plan', 'REAPPROVAL_REQUIRED',
                      (NOW, plan, None, tight_plan, tight_lease)))
        cases.append(('wrong-profile', 'LIMITS_PROFILE_MISMATCH',
                      (NOW, plan, None, plan, None, resolved('quick'))))
        for case in cases:
            name, code = case[0], case[1]
            with self.subTest(name=name):
                _, workspace, run_dir = make_run(self)
                target_plan, target_lease = plan, sample_lease(plan)
                now = NOW
                limits = resolved('standard')
                extra = case[2]
                if name in ('tampered', 'finished', 'canceled'):
                    target_plan, target_lease = extra(target_plan,
                                                       target_lease)
                elif name == 'effective-wider-than-plan':
                    now, target_plan, _, tight_p, tight_l = extra
                    target_plan, target_lease = tight_p, tight_l
                elif name == 'wrong-profile':
                    now, target_plan, _, target_plan, _, limits = extra
                elif name == 'expired':
                    now, target_plan, target_lease = extra
                elif name == 'not-yet-valid':
                    now, target_plan, target_lease = extra
                elif name == 'plan-mismatch':
                    now, target_plan, target_lease = extra
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    eb.BudgetLedger.open_lease(
                        run_dir, workspace_root=workspace, plan=target_plan,
                        lease=target_lease, limits=limits, now=now)
                self.assertEqual(caught.exception.code, code)
                self.assertFalse(
                    run_store.execution_ledger_path(run_dir).exists())

    def test_remaining_boundaries_and_can_start_are_exact_at_deadline(self):
        _, workspace, run_dir = make_run(self)
        limits = resolved('standard', user_seconds=1800)
        ledger = open_ledger(run_dir, workspace, limits=limits, now=NOW)
        self.assertEqual(ledger.remaining(now=NOW), 1800)
        self.assertEqual(ledger.remaining(now=NOW + 1799), 1)
        self.assertTrue(ledger.can_start(NOW + 1799))
        self.assertEqual(ledger.remaining(now=NOW + 1800), 0)
        self.assertFalse(ledger.can_start(NOW + 1800))
        self.assertEqual(ledger.remaining(now=NOW + 2000), 0)
        self.assertFalse(ledger.can_start(NOW + 2000))
        self.assertEqual(ledger.snapshot()['deadline_at'], NOW + 1800)

    def test_authorization_lease_expiry_blocks_starts_before_time_budget(self):
        _, workspace, run_dir = make_run(self)
        plan = sample_plan('quick')
        lease = sample_lease(plan, issued_at=NOW, expires_at=NOW + 120,
                             lease_id='lease-expiring',
                             grant_id='grant-expiring')
        ledger = open_ledger(run_dir, workspace, plan=plan, lease=lease,
                             limits=resolved('quick'), now=NOW)
        self.assertTrue(ledger.can_start(NOW + 119))
        self.assertFalse(ledger.can_start(NOW + 120))
        self.assertEqual(ledger.remaining(now=NOW + 120), 780)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 120)
        self.assertEqual(caught.exception.code, 'LEASE_EXPIRED')
        self.assertEqual(ledger.snapshot()['attempts']['total'], 0)


class LedgerRetryUsageTests(unittest.TestCase):
    def test_build_and_test_retries_are_counted_within_one_lease(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        first = ledger.reserve_attempt('build', NOW)
        self.assertEqual(first['kind'], 'build')
        self.assertEqual(first['number'], 1)
        self.assertEqual(first['total_number'], 1)
        self.assertIs(first['retry'], False)
        self.assertEqual(first['retries_used'], 0)
        self.assertEqual(first['started_at'], NOW)
        self.assertEqual(first['deadline_at'], NOW + 3600)
        self.assertFalse(ledger.can_start(NOW + 1))
        before = ledger.snapshot()
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 1)
        self.assertEqual(caught.exception.code, 'ATTEMPT_IN_PROGRESS')
        self.assertEqual(ledger.snapshot()['attempts'], before['attempts'])
        self.assertEqual(ledger.snapshot()['retries'], before['retries'])

        done = ledger.finish_attempt(
            'build', NOW + 10, outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
            cpu_seconds=5, memory_byte_seconds=1024)
        self.assertEqual(done['attempt_seconds'], 10)
        self.assertEqual(done['outcome'], eb.OUTCOME_INFRASTRUCTURE_ERROR)
        self.assertEqual(done['usage'], {
            'cpu_seconds': 5, 'memory_byte_seconds': 1024,
            'attempt_seconds': 10})
        self.assertEqual(ledger.snapshot()['last_outcomes']['build'],
                         eb.OUTCOME_INFRASTRUCTURE_ERROR)
        self.assertEqual(ledger.remaining(now=NOW + 10), 3590)

        second = ledger.reserve_attempt('build', NOW + 11)
        self.assertIs(second['retry'], True)
        self.assertEqual(second['number'], 2)
        self.assertEqual(second['total_number'], 2)
        self.assertEqual(second['retries_used'], 1)
        self.assertEqual(second['started_at'], NOW + 11)
        self.assertEqual(ledger.snapshot()['attempts'],
                         {'total': 2, 'build': 2, 'test': 0})
        self.assertEqual(ledger.snapshot()['retries'],
                         {'build': 1, 'test': 0})
        ledger.finish_attempt('build', NOW + 20,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        third = ledger.reserve_attempt('build', NOW + 21)
        self.assertIs(third['retry'], True)
        self.assertEqual(third['number'], 3)
        self.assertEqual(third['total_number'], 3)
        self.assertEqual(third['retries_used'], 2)
        ledger.finish_attempt('build', NOW + 30,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 31)
        self.assertEqual(caught.exception.code, 'RETRY_LIMIT_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 3, 'build': 3, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 2, 'test': 0})
        self.assertIsNone(snapshot['active_attempt'])

        first_test = ledger.reserve_attempt('test', NOW + 32)
        self.assertIs(first_test['retry'], False)
        self.assertEqual(first_test['retries_used'], 0)
        self.assertEqual(first_test['total_number'], 4)
        ledger.finish_attempt('test', NOW + 40,
                              outcome=eb.OUTCOME_TEST_FAILED,
                              cpu_seconds=7, memory_byte_seconds=2048)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('test', NOW + 41)
        self.assertEqual(caught.exception.code, 'RETRY_NOT_ALLOWED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 4, 'build': 3, 'test': 1})
        self.assertEqual(snapshot['retries'], {'build': 2, 'test': 0})
        self.assertEqual(snapshot['usage'], {
            'cpu_seconds': 12, 'memory_byte_seconds': 3072,
            'attempt_seconds': 36})
        self.assertEqual(snapshot['elapsed_seconds'], 41)
        reloaded = eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(reloaded.snapshot(), snapshot)

    def test_recoverable_test_retries_use_the_same_lease_until_exhausted(self):
        _, workspace, run_dir = make_run(self)
        limits = resolved('standard',
                          user_hard_caps={'test_retries': 1,
                                          'build_retries': 0})
        ledger = open_ledger(run_dir, workspace, limits=limits, now=NOW)
        ledger.reserve_attempt('test', NOW)
        ledger.finish_attempt('test', NOW + 1,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        retry = ledger.reserve_attempt('test', NOW + 2)
        self.assertIs(retry['retry'], True)
        self.assertEqual(retry['retries_used'], 1)
        self.assertEqual(retry['number'], 2)
        ledger.finish_attempt('test', NOW + 3,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('test', NOW + 4)
        self.assertEqual(caught.exception.code, 'RETRY_LIMIT_EXHAUSTED')
        self.assertEqual(ledger.snapshot()['retries']['test'], 1)
        self.assertEqual(ledger.snapshot()['attempts']['test'], 2)
        self.assertEqual(ledger.snapshot()['retries']['build'], 0)
        self.assertEqual(ledger.snapshot()['attempts']['build'], 0)

        ledger.reserve_attempt('build', NOW + 5)
        ledger.finish_attempt('build', NOW + 6,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 7)
        self.assertEqual(caught.exception.code, 'RETRY_LIMIT_EXHAUSTED')
        self.assertEqual(ledger.snapshot()['retries']['build'], 0)
        self.assertEqual(ledger.snapshot()['attempts']['build'], 1)
        self.assertEqual(ledger.snapshot()['lease_id'], 'lease-001')

    def test_nonrecoverable_outcomes_are_never_retried_to_pass(self):
        for outcome in (eb.OUTCOME_TEST_FAILED, eb.OUTCOME_POLICY_DENIED,
                        eb.OUTCOME_ABNORMAL, eb.OUTCOME_TIMED_OUT,
                        eb.OUTCOME_COMPLETED, eb.OUTCOME_CANCELED):
            with self.subTest(outcome=outcome):
                _, workspace, run_dir = make_run(self)
                ledger = open_ledger(run_dir, workspace, now=NOW)
                ledger.reserve_attempt('test', NOW)
                ledger.finish_attempt('test', NOW + 1, outcome=outcome)
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.reserve_attempt('test', NOW + 2)
                self.assertEqual(caught.exception.code, 'RETRY_NOT_ALLOWED')
                snapshot = ledger.snapshot()
                self.assertEqual(snapshot['attempts']['test'], 1)
                self.assertEqual(snapshot['retries']['test'], 0)
                self.assertEqual(snapshot['last_outcomes']['test'], outcome)

    def test_invalid_attempt_and_usage_values_leave_state_unchanged(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        for kind in ('collect', 'BUILD', '', None, True, 1):
            with self.subTest(kind=kind):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.reserve_attempt(kind, NOW)
                self.assertEqual(caught.exception.code, 'INVALID_KIND')
        for now in (True, False, 1.0, '1700000000', -1, None):
            with self.subTest(now=now):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.reserve_attempt('build', now)
                self.assertEqual(caught.exception.code, 'INVALID_TIME')
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.remaining(now=now)
                self.assertEqual(caught.exception.code, 'INVALID_TIME')
        ledger.reserve_attempt('build', NOW)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.finish_attempt('test', NOW + 1)
        self.assertEqual(caught.exception.code, 'ATTEMPT_KIND_MISMATCH')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.finish_attempt('build', NOW + 1, outcome='UNKNOWN')
        self.assertEqual(caught.exception.code, 'INVALID_OUTCOME')
        for bad in (True, False, -1, 1.0, '5', None):
            for arg in ('cpu_seconds', 'memory_byte_seconds'):
                with self.subTest(arg=arg, value=bad):
                    with self.assertRaises(
                            eb.ExecutionBudgetError) as caught:
                        ledger.finish_attempt(
                            'build', NOW + 1, outcome=eb.OUTCOME_COMPLETED,
                            **{arg: bad})
                    self.assertEqual(caught.exception.code, 'INVALID_USAGE')
                    with self.assertRaises(
                            eb.ExecutionBudgetError) as caught:
                        ledger.record_usage(NOW + 1, **{arg: bad})
                    self.assertEqual(caught.exception.code, 'INVALID_USAGE')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(snapshot['active_attempt']['kind'], 'build')
        self.assertEqual(snapshot['usage'], {
            'cpu_seconds': 0, 'memory_byte_seconds': 0,
            'attempt_seconds': 0})
        ledger.finish_attempt('build', NOW + 5, outcome=eb.OUTCOME_COMPLETED)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.finish_attempt('build', NOW + 6)
        self.assertEqual(caught.exception.code, 'NO_ACTIVE_ATTEMPT')
        self.assertEqual(ledger.snapshot()['usage']['attempt_seconds'], 5)

    def test_usage_accumulates_across_records_reload_and_terminal_state(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
                              cpu_seconds=5, memory_byte_seconds=100)
        recorded = ledger.record_usage(NOW + 15, cpu_seconds=2,
                                       memory_byte_seconds=50)
        self.assertEqual(recorded, {
            'cpu_seconds': 7, 'memory_byte_seconds': 150,
            'attempt_seconds': 10})
        reloaded = eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        snapshot = reloaded.snapshot()
        self.assertEqual(snapshot['usage'], recorded)
        self.assertEqual(snapshot['last_trusted_at'], NOW + 15)
        self.assertEqual(snapshot['elapsed_seconds'], 15)
        closed = reloaded.finish_lease(NOW + 20)
        self.assertEqual(closed['status'], 'FINISHED')
        self.assertEqual(closed['closed_at'], NOW + 20)
        self.assertEqual(closed['elapsed_seconds'], 20)
        self.assertEqual(closed['usage'], recorded)
        self.assertEqual(reloaded.remaining(now=NOW + 1), 0)
        self.assertEqual(reloaded.elapsed(now=NOW + 1), 20)
        self.assertFalse(reloaded.can_start(NOW + 1))
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            reloaded.reserve_attempt('build', NOW + 21)
        self.assertEqual(caught.exception.code, 'LEASE_CLOSED')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            reloaded.record_usage(NOW + 21, cpu_seconds=1)
        self.assertEqual(caught.exception.code, 'LEASE_CLOSED')
        again = reloaded.finish_lease(NOW + 30)
        self.assertEqual(again['closed_at'], NOW + 20)
        self.assertEqual(again['last_trusted_at'], NOW + 20)
        self.assertEqual(again['elapsed_seconds'], 20)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            reloaded.finish_lease(NOW + 31, status='CANCELED')
        self.assertEqual(caught.exception.code, 'LEASE_CLOSED')
        persisted = eb.BudgetLedger.load(
            run_dir, workspace_root=workspace).snapshot()
        self.assertEqual(persisted, closed)

    def test_finish_requires_attempts_closed_and_cancel_never_refunds(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('test', NOW)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.finish_lease(NOW + 5)
        self.assertEqual(caught.exception.code, 'ATTEMPT_IN_PROGRESS')
        self.assertEqual(ledger.snapshot()['status'], 'ACTIVE')
        ledger.finish_attempt('test', NOW + 6, outcome=eb.OUTCOME_CANCELED)
        canceled = ledger.finish_lease(NOW + 7, status='CANCELED')
        self.assertEqual(canceled['status'], 'CANCELED')
        self.assertEqual(canceled['attempts']['test'], 1)
        self.assertEqual(canceled['usage']['attempt_seconds'], 6)
        self.assertEqual(canceled['elapsed_seconds'], 7)
        self.assertEqual(ledger.remaining(now=NOW + 7), 0)
        self.assertFalse(ledger.can_start(NOW + 7))
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('test', NOW + 8)
        self.assertEqual(caught.exception.code, 'LEASE_CLOSED')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.finish_lease(NOW + 9, status='REVOKED')
        self.assertEqual(caught.exception.code, 'INVALID_STATUS')


class LedgerPrivacyTests(unittest.TestCase):
    def test_reserve_rejects_world_writable_existing_ledger_without_rewrite(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        execution = run_dir / 'execution'
        path = run_store.execution_ledger_path(run_dir)
        self.assertEqual(stat.S_IMODE(execution.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600)
        before = path.read_bytes()
        os.chmod(path, 0o666)
        try:
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.reserve_attempt('build', NOW + 1)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o666)
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.snapshot()
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.remaining(NOW + 1)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                eb.BudgetLedger.load(run_dir, workspace_root=workspace)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                open_ledger(run_dir, workspace, now=NOW + 2)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            self.assertEqual(path.read_bytes(), before)
        finally:
            os.chmod(path, 0o600)
        snapshot = eb.BudgetLedger.load(
            run_dir, workspace_root=workspace).snapshot()
        self.assertEqual(snapshot['attempts']['total'], 0)
        self.assertEqual(snapshot['last_trusted_at'], NOW)

    def test_precreated_open_execution_directory_is_rejected(self):
        _, workspace, run_dir = make_run(self)
        execution = run_dir / 'execution'
        execution.mkdir()
        os.chmod(execution, 0o755)
        path = run_store.execution_ledger_path(run_dir)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, now=NOW)
        self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
        self.assertEqual(stat.S_IMODE(execution.lstat().st_mode), 0o755)
        self.assertFalse(path.exists())

    def test_reserve_rejects_loosened_execution_directory_without_rewrite(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        execution = run_dir / 'execution'
        path = run_store.execution_ledger_path(run_dir)
        before = path.read_bytes()
        os.chmod(execution, 0o755)
        try:
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.reserve_attempt('build', NOW + 1)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(stat.S_IMODE(execution.lstat().st_mode), 0o755)
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                open_ledger(run_dir, workspace, now=NOW + 2)
            self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
            self.assertEqual(path.read_bytes(), before)
        finally:
            os.chmod(execution, 0o700)

    def test_foreign_owned_directory_or_ledger_is_rejected(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        path = run_store.execution_ledger_path(run_dir)
        real_euid = os.geteuid()
        with mock.patch.object(eb.os, 'geteuid', return_value=real_euid + 1):
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.reserve_attempt('build', NOW + 1)
        self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
        self.assertEqual(ledger.snapshot()['attempts']['total'], 0)

        real_lstat = os.lstat
        resolved_path = str(path.resolve())

        def foreign_ledger_lstat(target, *args, **kwargs):
            info = real_lstat(target, *args, **kwargs)
            if os.fspath(target) == resolved_path:
                return os.stat_result((
                    info.st_mode, info.st_ino, info.st_dev, info.st_nlink,
                    real_euid + 1, info.st_gid, info.st_size,
                    info.st_atime, info.st_mtime, info.st_ctime))
            return info

        with mock.patch.object(eb.os, 'lstat', side_effect=foreign_ledger_lstat):
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.reserve_attempt('build', NOW + 1)
        self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
        self.assertEqual(ledger.snapshot()['attempts']['total'], 0)


class LedgerTimeConcurrencyTests(unittest.TestCase):
    def test_restart_reload_keeps_accumulated_duration_retries_and_usage(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, plan=sample_plan('quick'),
                             lease=sample_lease(sample_plan('quick')),
                             limits=resolved('quick'), now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 30,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
                              cpu_seconds=10, memory_byte_seconds=1000)
        restarted = eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(restarted.remaining(now=NOW + 100), 800)
        self.assertEqual(restarted.elapsed(now=NOW + 100), 100)
        self.assertTrue(restarted.can_start(NOW + 100))
        self.assertEqual(restarted.snapshot()['deadline_at'], NOW + 900)
        retry = restarted.reserve_attempt('build', NOW + 100)
        self.assertIs(retry['retry'], True)
        self.assertEqual(retry['retries_used'], 1)
        restarted.finish_attempt('build', NOW + 110,
                                 outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
                                 cpu_seconds=5, memory_byte_seconds=500)
        restarted_again = eb.BudgetLedger.load(
            run_dir, workspace_root=workspace)
        snapshot = restarted_again.snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 2, 'build': 2, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 1, 'test': 0})
        self.assertEqual(snapshot['usage'], {
            'cpu_seconds': 15, 'memory_byte_seconds': 1500,
            'attempt_seconds': 40})
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['deadline_at'], NOW + 900)
        self.assertEqual(restarted_again.remaining(now=NOW + 200), 700)
        self.assertEqual(restarted_again.remaining(now=NOW + 899), 1)
        self.assertTrue(restarted_again.can_start(NOW + 899))
        self.assertEqual(restarted_again.remaining(now=NOW + 900), 0)
        self.assertFalse(restarted_again.can_start(NOW + 900))
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            restarted_again.reserve_attempt('test', NOW + 900)
        self.assertEqual(caught.exception.code, 'BUDGET_EXHAUSTED')
        final = eb.BudgetLedger.load(run_dir,
                                     workspace_root=workspace).snapshot()
        self.assertEqual(final['attempts'], snapshot['attempts'])
        self.assertEqual(final['retries'], snapshot['retries'])
        self.assertEqual(final['usage'], snapshot['usage'])
        self.assertEqual(final['deadline_at'], NOW + 900)

    def test_clock_rollback_never_extends_deadline_or_refunds_elapsed(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
                              cpu_seconds=1, memory_byte_seconds=10)
        self.assertEqual(ledger.remaining(now=NOW + 200), 3400)
        # A rollback to an earlier reading is measured against the stored
        # high-water time and is recorded; no time or usage is refunded.
        self.assertEqual(ledger.remaining(now=NOW + 50), 3400)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 200)
        self.assertEqual(snapshot['elapsed_seconds'], 200)
        self.assertIs(snapshot['clock_rollback_detected'], True)
        self.assertEqual(snapshot['clock_rollback_events'], 1)
        self.assertEqual(ledger.elapsed(now=NOW + 50), 200)
        self.assertEqual(ledger.snapshot()['clock_rollback_events'], 2)
        retry = ledger.reserve_attempt('build', NOW + 60)
        self.assertEqual(retry['started_at'], NOW + 200)
        self.assertEqual(retry['retry'], True)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 200)
        self.assertEqual(snapshot['deadline_at'], NOW + 3600)
        self.assertEqual(snapshot['elapsed_seconds'], 200)
        self.assertEqual(snapshot['retries']['build'], 1)
        finished = ledger.finish_attempt('build', NOW + 70,
                                         outcome=eb.OUTCOME_COMPLETED,
                                         cpu_seconds=4,
                                         memory_byte_seconds=40)
        self.assertEqual(finished['attempt_seconds'], 0)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 200)
        self.assertEqual(snapshot['usage'], {
            'cpu_seconds': 5, 'memory_byte_seconds': 50,
            'attempt_seconds': 10})
        # Time can advance again, but the first-lease deadline never moves.
        self.assertEqual(ledger.remaining(now=NOW + 300), 3300)
        self.assertEqual(ledger.snapshot()['deadline_at'], NOW + 3600)
        self.assertEqual(ledger.snapshot()['clock_rollback_detected'], True)

    def test_observed_deadline_and_rollback_do_not_grant_a_fresh_budget(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, plan=sample_plan('quick'),
                             lease=sample_lease(sample_plan('quick')),
                             limits=resolved('quick'), now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        self.assertFalse(ledger.can_start(NOW + 900))
        self.assertEqual(ledger.snapshot()['last_trusted_at'], NOW + 900)
        # Rolling the trusted clock back to an earlier reading cannot revive
        # the exhausted lease, whether queried or used to request an attempt.
        self.assertFalse(ledger.can_start(NOW + 1))
        self.assertEqual(ledger.remaining(now=NOW + 1), 0)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 2)
        self.assertEqual(caught.exception.code, 'BUDGET_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 900)
        self.assertEqual(snapshot['attempts']['total'], 1)
        self.assertEqual(snapshot['retries']['build'], 0)
        self.assertGreaterEqual(snapshot['clock_rollback_events'], 2)

    def test_timed_out_call_and_denied_attempt_advance_persisted_high_water(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 5000)
        self.assertEqual(caught.exception.code, 'BUDGET_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 5000)
        self.assertEqual(snapshot['elapsed_seconds'], 5000)
        self.assertEqual(snapshot['attempts'],
                         {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 0, 'test': 0})
        self.assertEqual(ledger.remaining(now=NOW + 1), 0)
        self.assertFalse(ledger.can_start(NOW + 1))

    def test_ledger_narrowing_shrinks_deadline_and_widening_never_persists(self):
        _, workspace, run_dir = make_run(self)
        limits = resolved('standard', user_seconds=1800)
        ledger = open_ledger(run_dir, workspace, limits=limits, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR,
                              cpu_seconds=3, memory_byte_seconds=30)
        narrowed = ledger.narrow_limits(
            {'cpu_count': 2, 'max_duration_seconds': 1200,
             'temp_disk_bytes': GIB, 'build_retries': 1}, NOW + 100)
        self.assertIsInstance(narrowed, eb.Limits)
        self.assertEqual(narrowed.profile, 'standard')
        self.assertEqual(narrowed.cpu_count, 2)
        self.assertEqual(narrowed.seconds, 1200)
        self.assertEqual(narrowed.temp_disk_bytes, GIB)
        self.assertEqual(narrowed.build_retries, 1)
        self.assertEqual(narrowed.memory_bytes, 8 * GIB)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['limits'], narrowed.as_dict())
        self.assertEqual(snapshot['deadline_at'], NOW + 1200)
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['elapsed_seconds'], 100)
        self.assertEqual(snapshot['attempts']['build'], 1)
        self.assertEqual(snapshot['usage']['cpu_seconds'], 3)
        self.assertEqual(ledger.remaining(now=NOW + 100), 1100)
        before = run_store.execution_ledger_path(run_dir).read_bytes()
        for proposed in ({'max_duration_seconds': 1201},
                         {'cpu_count': 3}, {'test_retries': 3},
                         {'temp_disk_bytes': 2 * GIB, 'cpu_count': 2}):
            with self.subTest(proposed=proposed):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.narrow_limits(proposed, NOW + 100)
                self.assertEqual(caught.exception.code,
                                 'REAPPROVAL_REQUIRED')
                self.assertEqual(
                    run_store.execution_ledger_path(run_dir).read_bytes(),
                    before)
        for bad in ({'cpu_count': True}, {'max_duration_seconds': 1200.0},
                    {'log_bytes': '100'}, {'unknown': 1}):
            with self.subTest(bad=bad):
                with self.assertRaises(eb.ExecutionBudgetError) as caught:
                    ledger.narrow_limits(bad, NOW + 100)
                self.assertEqual(caught.exception.code, 'INVALID_LIMIT')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.narrow_limits(resolved('quick'), NOW + 100)
        self.assertEqual(caught.exception.code, 'INVALID_PROFILE')
        exhausted = ledger.narrow_limits({'max_duration_seconds': 50},
                                         NOW + 100)
        self.assertEqual(exhausted.seconds, 50)
        self.assertEqual(ledger.snapshot()['deadline_at'], NOW + 50)
        self.assertEqual(ledger.remaining(now=NOW + 100), 0)
        self.assertFalse(ledger.can_start(NOW + 100))
        ledger.finish_lease(NOW + 100)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.narrow_limits({'cpu_count': 1}, NOW + 101)
        self.assertEqual(caught.exception.code, 'LEASE_CLOSED')

    def test_concurrent_reservations_are_atomic_under_workspace_lock(self):
        _, workspace, run_dir = make_run(self)
        open_ledger(run_dir, workspace, now=NOW)
        workers = 8
        barrier = threading.Barrier(workers)
        outcomes = []
        outcome_lock = threading.Lock()

        def reserve():
            ledger = eb.BudgetLedger.load(run_dir, workspace_root=workspace)
            barrier.wait(timeout=10)
            try:
                result = ledger.reserve_attempt('build', NOW)
                with outcome_lock:
                    outcomes.append(('ok', result))
            except eb.ExecutionBudgetError as exc:
                with outcome_lock:
                    outcomes.append(('error', exc.code))

        threads = [threading.Thread(target=reserve) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            self.assertFalse(thread.is_alive())
        winners = [value for kind, value in outcomes if kind == 'ok']
        errors = [value for kind, value in outcomes if kind == 'error']
        self.assertEqual(len(outcomes), workers)
        self.assertEqual(len(winners), 1, outcomes)
        self.assertEqual(winners[0]['number'], 1)
        self.assertEqual(errors, ['ATTEMPT_IN_PROGRESS'] * (workers - 1))
        snapshot = eb.BudgetLedger.load(
            run_dir, workspace_root=workspace).snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 1, 'build': 1, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 0, 'test': 0})
        self.assertEqual(snapshot['active_attempt']['kind'], 'build')
        self.assertEqual(snapshot['clock_rollback_events'], 0)

    def test_corrupt_tampered_symlinked_or_missing_snapshot_fails_closed(self):
        _, workspace, run_dir = make_run(self)
        path = run_store.execution_ledger_path(run_dir)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(caught.exception.code, 'LEDGER_NOT_FOUND')
        self.assertFalse(path.exists())

        open_ledger(run_dir, workspace, now=NOW)
        original = path.read_text('utf-8')
        path.write_text('{"schema_version": 1,', encoding='utf-8')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(caught.exception.code, 'LEDGER_INVALID')

        tampered = json.loads(original)
        tampered['deadline_at'] += 1000
        path.write_text(json.dumps(tampered), encoding='utf-8')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(caught.exception.code, 'LEDGER_INVALID')

        rewritten = json.loads(original)
        rewritten['attempts']['total'] = 5
        path.write_text(json.dumps(rewritten), encoding='utf-8')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(caught.exception.code, 'LEDGER_INVALID')

        path.unlink()
        outside = run_dir.parent.parent / 'outside.json'
        outside.write_text(original, encoding='utf-8')
        path.symlink_to(outside)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            eb.BudgetLedger.load(run_dir, workspace_root=workspace)
        self.assertEqual(caught.exception.code, 'LEDGER_UNSAFE')
        self.assertEqual(outside.read_text('utf-8'), original)

    def test_failed_atomic_replace_preserves_previous_snapshot(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        before = run_store.execution_ledger_path(run_dir).read_bytes()
        with mock.patch.object(state.os, 'replace',
                               side_effect=OSError('simulated disk failure')):
            with self.assertRaises(eb.ExecutionBudgetError) as caught:
                ledger.reserve_attempt('build', NOW)
        self.assertEqual(caught.exception.code, 'LEDGER_IO')
        self.assertEqual(run_store.execution_ledger_path(run_dir).read_bytes(),
                         before)
        snapshot = eb.BudgetLedger.load(
            run_dir, workspace_root=workspace).snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 0, 'build': 0, 'test': 0})
        self.assertIsNone(snapshot['active_attempt'])
        leftovers = [item for item in
                     run_store.execution_ledger_path(run_dir).parent.iterdir()
                     if item.name.endswith('.tmp')]
        self.assertEqual(leftovers, [])

    def test_narrowing_below_consumed_retries_is_denied_and_advances_clock(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        ledger.reserve_attempt('build', NOW + 11)
        ledger.finish_attempt('build', NOW + 20,
                              outcome=eb.OUTCOME_COMPLETED)
        self.assertEqual(ledger.snapshot()['retries']['build'], 1)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.narrow_limits({'build_retries': 0}, NOW + 100)
        self.assertEqual(caught.exception.code, 'RETRY_LIMIT_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['limits']['build_retries'], 2)
        self.assertEqual(snapshot['attempts'],
                         {'total': 2, 'build': 2, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 1, 'test': 0})
        self.assertEqual(snapshot['last_trusted_at'], NOW + 100)
        self.assertEqual(snapshot['elapsed_seconds'], 100)
        # A limit equal to already consumed retries is still a valid shrink.
        narrowed = ledger.narrow_limits({'build_retries': 1}, NOW + 110)
        self.assertEqual(narrowed.build_retries, 1)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['limits']['build_retries'], 1)
        self.assertEqual(snapshot['retries'], {'build': 1, 'test': 0})
        self.assertEqual(snapshot['last_trusted_at'], NOW + 110)

    def test_reopen_narrowing_below_consumed_retries_is_stable_denial(self):
        _, workspace, run_dir = make_run(self)
        ledger = open_ledger(run_dir, workspace, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_INFRASTRUCTURE_ERROR)
        ledger.reserve_attempt('build', NOW + 11)
        ledger.finish_attempt('build', NOW + 20,
                              outcome=eb.OUTCOME_COMPLETED)
        too_tight = resolved('standard', user_hard_caps={'build_retries': 0})
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, limits=too_tight, now=NOW + 200)
        self.assertEqual(caught.exception.code, 'RETRY_LIMIT_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['limits']['build_retries'], 2)
        self.assertEqual(snapshot['attempts'],
                         {'total': 2, 'build': 2, 'test': 0})
        self.assertEqual(snapshot['retries'], {'build': 1, 'test': 0})
        self.assertEqual(snapshot['last_trusted_at'], NOW + 200)
        self.assertEqual(snapshot['elapsed_seconds'], 200)
        enough = resolved('standard', user_hard_caps={'build_retries': 1})
        reopened = open_ledger(run_dir, workspace, limits=enough,
                               now=NOW + 210)
        snapshot = reopened.snapshot()
        self.assertEqual(snapshot['limits']['build_retries'], 1)
        self.assertEqual(snapshot['retries'], {'build': 1, 'test': 0})
        self.assertEqual(snapshot['last_trusted_at'], NOW + 210)

    def test_failed_widening_reopen_advances_persisted_clock_high_water(self):
        _, workspace, run_dir = make_run(self)
        narrow = resolved('standard', user_seconds=100,
                          user_hard_caps={'cpu_count': 2})
        ledger = open_ledger(run_dir, workspace, limits=narrow, now=NOW)
        ledger.reserve_attempt('build', NOW)
        ledger.finish_attempt('build', NOW + 10,
                              outcome=eb.OUTCOME_COMPLETED)
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, limits=resolved('standard'),
                        now=NOW + 150)
        self.assertEqual(caught.exception.code, 'REAPPROVAL_REQUIRED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['limits']['cpu_count'], 2)
        self.assertEqual(snapshot['limits']['max_duration_seconds'], 100)
        self.assertEqual(snapshot['deadline_at'], NOW + 100)
        self.assertEqual(snapshot['last_trusted_at'], NOW + 150)
        self.assertEqual(snapshot['elapsed_seconds'], 150)
        self.assertEqual(snapshot['attempts']['build'], 1)
        # A clock rollback after the refused widening cannot revive budget.
        self.assertEqual(ledger.remaining(now=NOW + 1), 0)
        self.assertFalse(ledger.can_start(NOW + 1))
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 2)
        self.assertEqual(caught.exception.code, 'BUDGET_EXHAUSTED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['last_trusted_at'], NOW + 150)
        self.assertGreaterEqual(snapshot['clock_rollback_events'], 1)


    def test_reopen_after_authorization_expiry_records_high_water_then_denies(self):
        _, workspace, run_dir = make_run(self)
        plan = sample_plan('quick')
        lease = sample_lease(plan, issued_at=NOW, expires_at=NOW + 120,
                             lease_id='lease-expiring',
                             grant_id='grant-expiring')
        ledger = open_ledger(run_dir, workspace, plan=plan, lease=lease,
                             limits=resolved('quick'), now=NOW)
        self.assertTrue(ledger.can_start(NOW + 119))
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, plan=plan, lease=lease,
                        limits=resolved('quick'), now=NOW + 200)
        self.assertEqual(caught.exception.code, 'LEASE_EXPIRED')
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['first_started_at'], NOW)
        self.assertEqual(snapshot['deadline_at'], NOW + 900)
        self.assertEqual(snapshot['last_trusted_at'], NOW + 200)
        self.assertEqual(snapshot['elapsed_seconds'], 200)
        # Even a rolled-back wall clock cannot revive the expired lease.
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            open_ledger(run_dir, workspace, plan=plan, lease=lease,
                        limits=resolved('quick'), now=NOW + 1)
        self.assertEqual(caught.exception.code, 'LEASE_EXPIRED')
        with self.assertRaises(eb.ExecutionBudgetError) as caught:
            ledger.reserve_attempt('build', NOW + 2)
        self.assertEqual(caught.exception.code, 'LEASE_EXPIRED')
        self.assertEqual(ledger.snapshot()['attempts']['total'], 0)
        self.assertEqual(ledger.snapshot()['last_trusted_at'], NOW + 200)


if __name__ == '__main__':
    unittest.main()

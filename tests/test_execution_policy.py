"""Contract tests for the independent task-approval boundary (v0.3 Task 2).

The pure evaluator is tested with real canonical plans and canonical grant
records.  The controller authority tests use only temporary directories or
an explicit in-process backend; no Docker, network or external process is
started.
"""

import copy
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_plan as ep
import execution_policy as xp
import policy
import rtc
from tools.controller import approval
from tools.controller.approval import (
    ApprovalAuthority,
    ApprovalError,
    InMemoryApprovalBackend,
)


NOW = 1_700_000_000
ISSUED = NOW - 300
EXPIRES = NOW + 600
PRINCIPAL = 'alice'
PROJECT_ID = 'a' * 64
RUN_ID = '20261219-121212'
SOURCE_SHA256 = 'sha256:' + '1' * 64
IMAGE_DIGEST = 'sha256:' + '2' * 64
IMAGE_DIGEST_V2 = 'sha256:' + '3' * 64
POLICY_VERSION = ep.POLICY_VERSION


def profile_limits(name):
    values = {
        'quick': (2, 4 * 1024 ** 3, 15 * 60, 1, 1),
        'standard': (4, 8 * 1024 ** 3, 60 * 60, 2, 2),
        'deep': (8, 16 * 1024 ** 3, 180 * 60, 3, 3),
    }
    cpu, memory, seconds, build_retries, test_retries = values[name]
    return {
        'cpu_count': cpu,
        'memory_bytes': memory,
        'max_duration_seconds': seconds,
        'build_retries': build_retries,
        'test_retries': test_retries,
    }


def sample_plan(**overrides):
    plan = {
        'schema_version': 1,
        'project_id': PROJECT_ID,
        'run_id': RUN_ID,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': {'os': 'linux', 'architecture': 'amd64'},
        'recipe_id': 'ctest-approved-v1',
        'test_ids': ['example-integration', 'example-unit'],
        'profiles': ['standard'],
        'limits': {
            'cpu_count': 4,
            'memory_bytes': 8 * 1024 ** 3,
            'max_duration_seconds': 1800,
            'build_retries': 1,
            'test_retries': 1,
        },
        'policy_version': POLICY_VERSION,
    }
    plan.update(overrides)
    return plan


def larger_plan(**overrides):
    plan = sample_plan(
        image_digest=IMAGE_DIGEST_V2,
        limits={
            'cpu_count': 4,
            'memory_bytes': 8 * 1024 ** 3,
            'max_duration_seconds': 3600,
            'build_retries': 2,
            'test_retries': 2,
        },
    )
    plan.update(overrides)
    return plan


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


def l1_scope(plan=None):
    plan = sample_plan() if plan is None else plan
    return {
        'image_digest': plan['image_digest'],
        'network': [],
        'dependencies': [],
        'budget': dict(plan['limits']),
    }


def l2_scope(plan=None, *, network=('pypi.org',), dependencies=('zlib',),
             budget=None):
    plan = larger_plan() if plan is None else plan
    return {
        'image_digest': plan['image_digest'],
        'network': list(network),
        'dependencies': list(dependencies),
        'budget': dict(plan['limits'] if budget is None else budget),
    }


_grant_counter = [0]


def make_grant(plan=None, *, actions=('build', 'test'), principal=PRINCIPAL,
               issued_at=ISSUED, expires_at=EXPIRES, scope=None, level=None,
               grant_id=None, issuer=xp.DEFAULT_ISSUER):
    plan = sample_plan() if plan is None else plan
    if grant_id is None:
        _grant_counter[0] += 1
        grant_id = 'gr-pure-%04d' % _grant_counter[0]
    return xp.create_grant(
        plan, grant_id=grant_id, principal=principal, actions=list(actions),
        issued_at=issued_at, expires_at=expires_at, scope=scope, level=level,
        issuer=issuer)


class PureCheckMatrixTests(unittest.TestCase):
    def assertDecision(self, result, decision, reason=None):
        self.assertEqual(result['decision'], decision, result)
        if reason is not None:
            self.assertEqual(result['reason'], reason, result)

    def test_l0_read_only_allowed_without_grant_in_both_modes(self):
        for mode in ('auto', 'interactive'):
            with self.subTest(mode=mode):
                self.assertEqual(
                    xp.check(level='L0', mode=mode, grant=None), 'ALLOW')
                result = xp.authorize(
                    None, 'read_materials', PRINCIPAL, NOW, mode=mode)
                self.assertDecision(result, 'ALLOW', 'READ_ONLY_ALLOWED')
                self.assertEqual(result['level'], 'L0')
        # L0 does not need a plan digest, a grant, or a gate request.
        for action in ('read_materials', 'validate_materials',
                       'archive_materials', 'report'):
            with self.subTest(action=action):
                self.assertEqual(
                    xp.authorize(sample_plan(), action, PRINCIPAL, NOW)['decision'],
                    'ALLOW')

    def test_l1_missing_grant_needs_authorization_even_when_old_gate_allows(self):
        # The legacy gate allows auto isolated tasks without confirmation.
        legacy = policy.execution_gate(gate_request('auto'))
        self.assertEqual(legacy, {'decision': 'ALLOW',
                                  'reason': 'USER_SPECIFIED_ISOLATED'})
        self.assertEqual(
            xp.check(level='L1', mode='auto', grant=None),
            'NEED_AUTHORIZATION')
        plan = sample_plan()
        for mode in ('auto', 'interactive'):
            with self.subTest(mode=mode):
                result = xp.authorize(
                    plan, 'test', PRINCIPAL, NOW, mode=mode,
                    grant=None, gate_request=gate_request(mode))
                self.assertDecision(result, 'NEED_AUTHORIZATION', 'GRANT_REQUIRED')
        # Existing isolated capability also cannot replace the grant.
        existing = xp.authorize(
            plan, 'build', PRINCIPAL, NOW, mode='auto', grant=None,
            gate_request=gate_request('auto',
                                      environment='existing_isolated'))
        self.assertDecision(existing, 'NEED_AUTHORIZATION', 'GRANT_REQUIRED')

    def test_l3_permanently_blocked_for_both_modes_and_any_record(self):
        grant = make_grant()
        self.assertEqual(
            xp.check(level='L3', mode='interactive', grant=grant), 'BLOCKED')
        for mode in ('auto', 'interactive'):
            for action in ('privileged_container', 'host_direct', 'host_mount',
                           'sensitive_mount', 'disable_isolation'):
                with self.subTest(mode=mode, action=action):
                    result = xp.authorize(
                        sample_plan(), action, PRINCIPAL, NOW, mode=mode,
                        grant=grant, gate_request=gate_request(
                            mode, authorized=True))
                    self.assertDecision(result, 'BLOCKED', 'FORBIDDEN_ACTION')
                    direct = xp.check(
                        level='L3', mode=mode, grant=grant, action=action,
                        plan=sample_plan(), principal=PRINCIPAL, now=NOW,
                        gate_request=gate_request(mode, authorized=True))
                    self.assertEqual(direct, 'BLOCKED')
        self.assertRaises(xp.ExecutionPolicyError, make_grant,
                          actions=('privileged_container',))
        self.assertRaises(xp.ExecutionPolicyError, make_grant,
                          actions=('host_direct',))
        self.assertRaises(xp.ExecutionPolicyError, make_grant,
                          actions=('disable_isolation',))
        self.assertRaises(xp.ExecutionPolicyError, xp.create_grant,
                          sample_plan(), grant_id='gr-l3', principal=PRINCIPAL,
                          actions=['build'], issued_at=ISSUED,
                          expires_at=EXPIRES, level='L3')

    def test_host_direct_old_gate_allow_is_still_blocked_by_new_layer(self):
        plan = sample_plan()
        grant = make_grant(plan)
        for mode in ('auto', 'interactive'):
            request = gate_request(
                mode, environment='host', authorized=True,
                isolation_verified=False)
            # policy.py is deliberately unchanged: authorized host still ALLOW.
            self.assertEqual(
                policy.execution_gate(request)['decision'], 'ALLOW')
            result = xp.authorize(
                plan, 'test', PRINCIPAL, NOW, mode=mode, grant=grant,
                gate_request=request)
            self.assertDecision(result, 'BLOCKED', 'HOST_EXECUTION_FORBIDDEN')
            self.assertEqual(policy.execution_gate(request)['decision'], 'ALLOW')

    def test_valid_grant_still_requires_legacy_gate_allow(self):
        plan = sample_plan()
        grant = make_grant(plan)
        auto_gate = gate_request('auto')
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto', grant=grant,
            gate_request=auto_gate)
        self.assertDecision(result, 'ALLOW', 'TASK_AUTHORIZED')
        self.assertEqual(result['gate']['decision'], 'ALLOW')

        # Interactive mode needs the host confirmation through the old gate.
        no_confirm = gate_request('interactive', authorized=False)
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='interactive', grant=grant,
            gate_request=no_confirm)
        self.assertDecision(result, 'NEED_AUTHORIZATION',
                            policy.USER_CONFIRMATION_REQUIRED)
        confirmed = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='interactive', grant=grant,
            gate_request=gate_request('interactive', authorized=True))
        self.assertDecision(confirmed, 'ALLOW', 'TASK_AUTHORIZED')

        cases = [
            ({'isolation_verified': False}, 'BLOCKED',
             policy.ISOLATION_UNVERIFIED),
            ({'environment': 'unknown'}, 'BLOCKED',
             policy.UNKNOWN_ENVIRONMENT),
            ({'test_available': False}, 'NO_TEST_AVAILABLE',
             policy.NO_TEST_ENTRY),
            ({'service_required': True, 'service_available': False},
             'NO_TEST_AVAILABLE', policy.SERVICE_UNAVAILABLE),
        ]
        for override, decision, reason in cases:
            with self.subTest(override=override):
                result = xp.authorize(
                    plan, 'test', PRINCIPAL, NOW, mode='auto', grant=grant,
                    gate_request=gate_request('auto', **override))
                self.assertDecision(result, decision, reason)

    def test_missing_gate_request_fails_closed(self):
        plan = sample_plan()
        grant = make_grant(plan)
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto', grant=grant,
            gate_request=None)
        self.assertDecision(result, 'BLOCKED', 'EXECUTION_GATE_REQUIRED')
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto', grant=grant,
            gate_request='allow')
        self.assertDecision(result, 'BLOCKED', 'INVALID_REQUEST')

    def test_interactive_mode_cannot_be_downgraded_by_gate_request_mode(self):
        plan = sample_plan()
        grant = make_grant(plan)
        downgraded = gate_request('auto', authorized=False)
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='interactive', grant=grant,
            gate_request=downgraded)
        self.assertDecision(result, 'NEED_AUTHORIZATION',
                            policy.USER_CONFIRMATION_REQUIRED)
        # The caller's gate mapping is never mutated.
        self.assertEqual(downgraded, gate_request('auto', authorized=False))

    def test_invalid_requests_levels_modes_and_actions_fail_closed(self):
        plan = sample_plan()
        grant = make_grant(plan)
        for bad in ('L9', '', None, 1, 'L1x'):
            with self.subTest(level=bad):
                self.assertEqual(
                    xp.check(level=bad, mode='auto', grant=None), 'BLOCKED')
        for bad in ('YOLO', '', None, 1, 'manual'):
            with self.subTest(mode=bad):
                self.assertEqual(
                    xp.check(level='L1', mode=bad, grant=grant,
                             action='test', plan=plan, principal=PRINCIPAL,
                             now=NOW, gate_request=gate_request('auto')),
                    'BLOCKED')
        unknown = xp.authorize(
            plan, 'shell', PRINCIPAL, NOW, grant=grant,
            gate_request=gate_request('auto'))
        self.assertDecision(unknown, 'BLOCKED', 'UNKNOWN_ACTION')
        for bad in (None, 1, [], '  '):
            with self.subTest(action=bad):
                result = xp.authorize(
                    plan, bad, PRINCIPAL, NOW, grant=grant,
                    gate_request=gate_request('auto'))
                self.assertDecision(result, 'BLOCKED', 'INVALID_ACTION')
        mismatch = xp.check(
            level='L1', mode='auto', grant=grant, action='fetch_dependencies',
            plan=plan, principal=PRINCIPAL, now=NOW,
            gate_request=gate_request('auto'))
        self.assertEqual(mismatch, 'BLOCKED')
        invalid_plan = sample_plan(command=['sh', '-c', 'id'])
        result = xp.authorize(
            invalid_plan, 'test', PRINCIPAL, NOW, grant=grant,
            gate_request=gate_request('auto'))
        self.assertDecision(result, 'BLOCKED', 'INVALID_PLAN')

    def test_valid_grant_without_full_context_never_allows(self):
        plan = sample_plan()
        grant = make_grant(plan)
        for kwargs in ({'plan': None, 'principal': PRINCIPAL, 'now': NOW},
                       {'plan': plan, 'principal': None, 'now': NOW},
                       {'plan': plan, 'principal': PRINCIPAL, 'now': None}):
            with self.subTest(kwargs=sorted(kwargs)):
                decision = xp.check(
                    level='L1', mode='auto', grant=grant, action='test',
                    gate_request=gate_request('auto'), **kwargs)
                self.assertEqual(decision, 'BLOCKED')
        for bad in ('bad record', 7, [], None):
            if bad is None:
                continue
            result = xp.authorize(
                plan, 'test', PRINCIPAL, NOW, grant=bad,
                gate_request=gate_request('auto'))
            self.assertEqual(result['decision'], 'BLOCKED')

    def test_evaluator_does_not_mutate_inputs(self):
        plan = sample_plan()
        grant = make_grant(plan)
        gate = gate_request('interactive', authorized=True)
        plan_copy = copy.deepcopy(plan)
        grant_copy = copy.deepcopy(grant)
        gate_copy = copy.deepcopy(gate)
        result = xp.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='interactive', grant=grant,
            gate_request=gate)
        self.assertEqual(result['decision'], 'ALLOW')
        self.assertEqual(plan, plan_copy)
        self.assertEqual(grant, grant_copy)
        self.assertEqual(gate, gate_copy)


class GrantBindingTests(unittest.TestCase):
    def decide(self, plan, action, principal, now, grant, **kwargs):
        kwargs.setdefault('mode', 'auto')
        kwargs.setdefault('gate_request', gate_request(kwargs['mode']))
        return xp.authorize(
            plan, action, principal, now, grant=grant, **kwargs)

    def test_grant_is_bound_to_principal(self):
        plan = sample_plan()
        grant = make_grant(plan, principal=PRINCIPAL)
        ok = self.decide(plan, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(ok['decision'], 'ALLOW')
        bad = self.decide(plan, 'test', 'bob', NOW, grant)
        self.assertEqual(bad['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(bad['reason'], 'PRINCIPAL_MISMATCH')

    def test_grant_is_bound_to_project_and_run(self):
        plan = sample_plan()
        grant = make_grant(plan, principal=PRINCIPAL)
        other_project = sample_plan(project_id='b' * 64)
        wrong_project = self.decide(other_project, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(wrong_project['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(wrong_project['reason'], 'PROJECT_MISMATCH')
        other_run = sample_plan(run_id='20261220-090909')
        wrong_run = self.decide(other_run, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(wrong_run['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(wrong_run['reason'], 'RUN_MISMATCH')

    def test_grant_is_bound_to_canonical_plan_digest(self):
        plan = sample_plan()
        grant = make_grant(plan)
        self.assertEqual(grant['plan_digest'], ep.plan_id(ep.validate_plan(plan)))
        # Semantically identical plan with different key insertion order.
        reordered = {key: plan[key] for key in reversed(list(plan))}
        self.assertEqual(reordered, plan)
        self.assertEqual(reordered['platform'], plan['platform'])
        ok = self.decide(reordered, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(ok['decision'], 'ALLOW')
        changed_cases = [
            sample_plan(image_digest=IMAGE_DIGEST_V2),
            sample_plan(test_ids=['example-unit']),
            sample_plan(recipe_id='ctest-approved-v2'),
            sample_plan(limits={**plan['limits'], 'max_duration_seconds': 1801}),
            sample_plan(source_sha256='sha256:' + '9' * 64),
        ]
        for changed in changed_cases:
            with self.subTest(changed=changed):
                self.assertNotEqual(ep.plan_id(ep.validate_plan(changed)),
                                    grant['plan_digest'])
                bad = self.decide(changed, 'test', PRINCIPAL, NOW, grant)
                self.assertEqual(bad['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(bad['reason'], 'PLAN_CHANGED')

    def test_other_policy_version_plan_is_blocked(self):
        plan = sample_plan(policy_version='rtc-execution-policy-v2')
        grant = make_grant(sample_plan())
        result = self.decide(plan, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(result['decision'], 'BLOCKED')
        self.assertEqual(result['reason'], 'UNSUPPORTED_POLICY_VERSION')
        with self.assertRaises(xp.ExecutionPolicyError):
            make_grant(plan)

    def test_grant_is_bound_to_allowed_actions(self):
        plan = sample_plan()
        grant = make_grant(plan, actions=('build',))
        self.assertEqual(self.decide(plan, 'build', PRINCIPAL, NOW, grant)['decision'],
                         'ALLOW')
        bad = self.decide(plan, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(bad['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(bad['reason'], 'ACTION_NOT_AUTHORIZED')
        bad = self.decide(plan, 'collect_metrics', PRINCIPAL, NOW, grant)
        self.assertEqual(bad['reason'], 'ACTION_NOT_AUTHORIZED')

    def test_grant_cannot_mix_l1_and_l2_actions(self):
        with self.assertRaises(xp.ExecutionPolicyError) as caught:
            make_grant(sample_plan(), actions=('build', 'fetch_dependencies'))
        self.assertEqual(caught.exception.code, 'MIXED_LEVEL_ACTIONS')

    def test_grant_time_window_uses_explicit_clock(self):
        plan = sample_plan()
        grant = make_grant(plan, issued_at=ISSUED, expires_at=EXPIRES)
        before = self.decide(plan, 'test', PRINCIPAL, ISSUED - 1, grant)
        self.assertEqual(before['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(before['reason'], 'GRANT_NOT_YET_VALID')
        self.assertEqual(
            self.decide(plan, 'test', PRINCIPAL, ISSUED, grant)['decision'],
            'ALLOW')
        self.assertEqual(
            self.decide(plan, 'test', PRINCIPAL, EXPIRES - 1, grant)['decision'],
            'ALLOW')
        at_expiry = self.decide(plan, 'test', PRINCIPAL, EXPIRES, grant)
        self.assertEqual(at_expiry['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(at_expiry['reason'], 'GRANT_EXPIRED')
        after = self.decide(plan, 'test', PRINCIPAL, EXPIRES + 100, grant)
        self.assertEqual(after['reason'], 'GRANT_EXPIRED')

    def test_invalid_grant_issue_arguments_are_rejected(self):
        plan = sample_plan()
        base = dict(grant_id='gr-bad', principal=PRINCIPAL, actions=['test'],
                    issued_at=ISSUED, expires_at=EXPIRES)
        cases = [
            ({'expires_at': ISSUED}, 'INVALID_TIME'),
            ({'issued_at': float('nan')}, 'INVALID_TIME'),
            ({'issued_at': True}, 'INVALID_TIME'),
            ({'principal': ''}, 'INVALID_PRINCIPAL'),
            ({'principal': ' alice '}, 'INVALID_PRINCIPAL'),
            ({'actions': []}, 'INVALID_ACTION'),
            ({'actions': ['build', 'build']}, 'INVALID_ACTION'),
            ({'actions': ['read_materials']}, 'GRANT_NOT_REQUIRED'),
            ({'actions': ['host_direct']}, 'FORBIDDEN_ACTION'),
            ({'grant_id': '../escape'}, 'INVALID_GRANT_ID'),
        ]
        for override, code in cases:
            with self.subTest(override=override):
                kwargs = {**base, **override}
                with self.assertRaises(xp.ExecutionPolicyError) as caught:
                    xp.create_grant(plan, **kwargs)
                self.assertEqual(caught.exception.code, code)

    def test_tampered_grant_record_is_rejected(self):
        plan = sample_plan()
        grant = make_grant(plan)
        mutations = [
            ('principal', 'bob'),
            ('expires_at', EXPIRES + 10_000),
            ('revoked', True),
            ('actions', ['test']),
            ('plan_digest', 'f' * 64),
            ('issuer', 'self-signed-agent'),
        ]
        for field, value in mutations:
            with self.subTest(field=field):
                tampered = copy.deepcopy(grant)
                tampered[field] = value
                bad = self.decide(plan, 'test', PRINCIPAL, NOW, tampered)
                self.assertEqual(bad['decision'], 'BLOCKED')
                self.assertEqual(bad['reason'], 'GRANT_TAMPERED')
        for mutate in (
                lambda g: g['scope'].__setitem__('dependencies', ['evil']),
                lambda g: g['scope']['budget'].__setitem__(
                    'max_duration_seconds', 99999),
                lambda g: g.pop('record_digest'),
                lambda g: g.__setitem__('record_digest', '0' * 64)):
            with self.subTest(mutation=mutate):
                tampered = copy.deepcopy(grant)
                mutate(tampered)
                bad = self.decide(plan, 'test', PRINCIPAL, NOW, tampered)
                self.assertEqual(bad['decision'], 'BLOCKED')
                self.assertEqual(bad['reason'], 'GRANT_TAMPERED')

    def test_revoked_grant_record_needs_authorization(self):
        plan = sample_plan()
        grant = make_grant(plan)
        revoked = xp.revoke_grant_record(grant)
        self.assertTrue(revoked['revoked'])
        self.assertFalse(grant['revoked'])
        bad = self.decide(plan, 'test', PRINCIPAL, NOW, revoked)
        self.assertEqual(bad['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(bad['reason'], 'GRANT_REVOKED')

    def test_wrong_issuer_record_is_rejected(self):
        plan = sample_plan()
        grant = make_grant(plan, issuer='agent-self-signed')
        bad = self.decide(plan, 'test', PRINCIPAL, NOW, grant)
        self.assertEqual(bad['decision'], 'BLOCKED')
        self.assertEqual(bad['reason'], 'UNTRUSTED_ISSUER')


class ScopeTests(unittest.TestCase):
    def decide(self, plan, action, grant, *, principal=PRINCIPAL, now=NOW,
               mode='auto', requested_scope=None, l1_grant=None):
        return xp.authorize(
            plan, action, principal, now, mode=mode, grant=grant,
            l1_grant=l1_grant, requested_scope=requested_scope,
            gate_request=gate_request(mode))

    def test_l1_grant_is_offline_bounded_and_bound_to_image_and_budget(self):
        plan = sample_plan()
        good = make_grant(plan)
        self.assertEqual(good['scope'], l1_scope(plan))
        ok = self.decide(plan, 'build', good)
        self.assertEqual(ok['decision'], 'ALLOW')
        # An L1 grant cannot approve network or new dependencies.
        for override in ({'network': ['pypi.org']},
                         {'dependencies': ['zlib']}):
            with self.subTest(override=override):
                with self.assertRaises(xp.ExecutionPolicyError) as caught:
                    make_grant(plan, scope={**l1_scope(plan), **override})
                self.assertEqual(caught.exception.code, 'SCOPE_NOT_AUTHORIZED')
                result = self.decide(
                    plan, 'build', good,
                    requested_scope={**l1_scope(plan), **override})
                self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(result['reason'], 'SCOPE_NOT_AUTHORIZED')
        # Image digest and approved budget cannot be widened by a request.
        for override in ({'image_digest': IMAGE_DIGEST_V2},
                         {'budget': {**plan['limits'],
                                     'max_duration_seconds': 1801}}):
            with self.subTest(override=override):
                result = self.decide(
                    plan, 'build', good,
                    requested_scope={**l1_scope(plan), **override})
                self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(result['reason'], 'SCOPE_NOT_AUTHORIZED')
        # Issuance refuses a scope below the plan's requested resources.
        lower = {**l1_scope(plan),
                 'budget': {**plan['limits'], 'cpu_count': 1}}
        with self.assertRaises(xp.ExecutionPolicyError) as caught:
            make_grant(plan, scope=lower)
        self.assertEqual(caught.exception.code, 'SCOPE_NOT_AUTHORIZED')
        other_image = {**l1_scope(plan), 'image_digest': IMAGE_DIGEST_V2}
        with self.assertRaises(xp.ExecutionPolicyError):
            make_grant(plan, scope=other_image)

    def test_l2_grant_scope_bounds_network_dependencies_image_and_budget(self):
        plan = larger_plan()
        scope = l2_scope(
            plan, network=('pypi.org', 'files.pythonhosted.org'),
            dependencies=('openssl', 'zlib'))
        grant = make_grant(plan, actions=('fetch_dependencies',),
                           level='L2', scope=scope)
        l1 = make_grant(plan, actions=('build', 'test'))
        ok = self.decide(plan, 'fetch_dependencies', grant, l1_grant=l1,
                         requested_scope=scope)
        self.assertEqual(ok['decision'], 'ALLOW')
        self.assertEqual(ok['reason'], 'TASK_AUTHORIZED')
        self.assertEqual(ok['level'], 'L2')
        # A tighter subset of the same approval is still inside the grant.
        tighter = {
            'image_digest': plan['image_digest'],
            'network': ['pypi.org'],
            'dependencies': ['zlib'],
            'budget': {**plan['limits'], 'max_duration_seconds': 1800},
        }
        self.assertEqual(
            self.decide(plan, 'fetch_dependencies', grant, l1_grant=l1,
                        requested_scope=tighter)['decision'], 'ALLOW')
        widenings = [
            {'network': ['pypi.org', 'evil.invalid']},
            {'dependencies': ['openssl', 'zlib', 'new-dep']},
            {'image_digest': IMAGE_DIGEST},
            {'budget': {**plan['limits'], 'max_duration_seconds': 3601}},
            {'budget': {**plan['limits'], 'build_retries': 3}},
        ]
        for override in widenings:
            with self.subTest(override=override):
                result = self.decide(
                    plan, 'fetch_dependencies', grant, l1_grant=l1,
                    requested_scope={**scope, **override})
                self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(result['reason'], 'SCOPE_NOT_AUTHORIZED')

    def test_l2_grant_issuance_requires_matching_scope(self):
        plan = larger_plan()
        bad_scopes = [
            l2_scope(plan, network=(), dependencies=('zlib',)),
            l2_scope(plan, network=('pypi.org',), dependencies=()),
        ]
        for scope in bad_scopes:
            with self.subTest(scope=scope):
                with self.assertRaises(xp.ExecutionPolicyError) as caught:
                    make_grant(plan, actions=('fetch_dependencies',), level='L2',
                               scope=scope)
                self.assertEqual(caught.exception.code, 'SCOPE_NOT_AUTHORIZED')
        with self.assertRaises(xp.ExecutionPolicyError) as caught:
            make_grant(plan, actions=('pull_image',), level='L2',
                       scope=l2_scope(plan, network=(), dependencies=()))
        self.assertEqual(caught.exception.code, 'SCOPE_NOT_AUTHORIZED')
        good = make_grant(
            plan, actions=('pull_image',), level='L2',
            scope=l2_scope(plan, network=('registry.invalid',),
                           dependencies=()))
        self.assertEqual(good['level'], 'L2')
        too_small = l2_scope(
            plan, budget={**plan['limits'], 'max_duration_seconds': 1800})
        with self.assertRaises(xp.ExecutionPolicyError) as caught:
            make_grant(plan, actions=('increase_budget',), level='L2',
                       scope=too_small)
        self.assertEqual(caught.exception.code, 'SCOPE_NOT_AUTHORIZED')


class L2ReapprovalPureTests(unittest.TestCase):
    def decide(self, plan, action, *, grant=None, l1_grant=None,
               requested_scope=None, mode='auto', now=NOW, principal=PRINCIPAL):
        return xp.authorize(
            plan, action, principal, now, mode=mode, grant=grant,
            l1_grant=l1_grant, requested_scope=requested_scope,
            gate_request=gate_request(mode))

    def test_l2_without_l1_reapproval_is_denied(self):
        plan_v1 = sample_plan()
        plan_v2 = larger_plan()
        l1_old = make_grant(plan_v1)
        l2 = make_grant(plan_v2, actions=('fetch_dependencies',), level='L2',
                        scope=l2_scope(plan_v2))
        missing = self.decide(plan_v2, 'fetch_dependencies', grant=l2)
        self.assertEqual(missing['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(missing['reason'], 'L1_APPROVAL_REQUIRED')
        old_l1 = self.decide(plan_v2, 'fetch_dependencies', grant=l2,
                             l1_grant=l1_old)
        self.assertEqual(old_l1['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(old_l1['reason'], 'L1_APPROVAL_INVALID')
        # Even a valid L2 record cannot make the old L1 grant cover plan_v2.
        l1_bad = self.decide(plan_v2, 'build', grant=l1_old)
        self.assertEqual(l1_bad['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(l1_bad['reason'], 'PLAN_CHANGED')
        fresh_l1 = make_grant(plan_v2)
        ok = self.decide(plan_v2, 'fetch_dependencies', grant=l2,
                         l1_grant=fresh_l1,
                         requested_scope=l2_scope(plan_v2))
        self.assertEqual(ok['decision'], 'ALLOW')
        self.assertEqual(ok['level'], 'L2')
        # Approving L2 must not bypass the old execution gate.
        for override, decision, reason in (
                ({'isolation_verified': False}, 'BLOCKED',
                 policy.ISOLATION_UNVERIFIED),
                ({'environment': 'host', 'authorized': True}, 'BLOCKED',
                 'HOST_EXECUTION_FORBIDDEN')):
            with self.subTest(override=override):
                denied = xp.authorize(
                    plan_v2, 'fetch_dependencies', PRINCIPAL, NOW,
                    mode='auto', grant=l2, l1_grant=fresh_l1,
                    requested_scope=l2_scope(plan_v2),
                    gate_request=gate_request('auto', **override))
                self.assertEqual(denied['decision'], decision)
                self.assertEqual(denied['reason'], reason)

    def test_l2_grant_does_not_cover_another_l2_action(self):
        plan = larger_plan()
        l1 = make_grant(plan)
        pull = make_grant(plan, actions=('pull_image',), level='L2',
                          scope=l2_scope(plan, network=('registry.invalid',),
                                         dependencies=()))
        result = self.decide(
            plan, 'fetch_dependencies', grant=pull, l1_grant=l1,
            requested_scope=l2_scope(plan))
        self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(result['reason'], 'ACTION_NOT_AUTHORIZED')
        # A cheaper offline L1 grant cannot be promoted to the L2 request.
        result = self.decide(
            plan, 'fetch_dependencies', grant=l1, l1_grant=l1,
            requested_scope=l2_scope(plan))
        self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(result['reason'], 'LEVEL_NOT_AUTHORIZED')


IMAGE_DIGEST_V3 = 'sha256:' + '4' * 64


def deeper_plan(**overrides):
    plan = sample_plan(
        profiles=['deep'],
        limits=profile_limits('deep'),
        image_digest=IMAGE_DIGEST_V3,
    )
    plan.update(overrides)
    return plan


def memory_authority():
    return ApprovalAuthority(backend=InMemoryApprovalBackend())


def issue(authority, plan=None, *, actions=('build', 'test'),
          principal=PRINCIPAL, issued_at=ISSUED, expires_at=EXPIRES,
          scope=None, level=None):
    plan = sample_plan() if plan is None else plan
    return authority.issue_grant(
        plan, principal=principal, actions=list(actions),
        issued_at=issued_at, expires_at=expires_at, scope=scope,
        level=level)


class FakeController:
    """Fake controller that records jobs only after authority ALLOW.

    It deliberately holds the only reference to the in-process/prototype
    authority; no Docker or other external process exists in these tests.
    """

    def __init__(self, authority):
        self.authority = authority
        self.started_jobs = []

    def start(self, plan, action, principal, now, *, mode='auto',
              gate_request=None, requested_scope=None, lease_id=None):
        result = self.authority.authorize(
            plan, action, principal, now, mode=mode,
            gate_request=gate_request, requested_scope=requested_scope,
            lease_id=lease_id)
        level = xp.action_level(action)
        if (result['decision'] == policy.ALLOW and level in ('L1', 'L2')
                and lease_id is None):
            self.started_jobs.append({
                'action': action,
                'level': level,
                'lease_id': result['lease_id'],
                'grant_id': result['grant_id'],
                'plan_digest': result['plan_digest'],
            })
        return result


class AuthorityMatrixTests(unittest.TestCase):
    def test_matrix_levels_modes_and_grant_states_no_job_when_denied(self):
        states = ('missing', 'valid', 'expired', 'revoked', 'wrong_user',
                  'wrong_run', 'changed_plan', 'replay')
        for level in ('L0', 'L1', 'L2', 'L3'):
            for mode in ('auto', 'interactive'):
                for state in states:
                    with self.subTest(level=level, mode=mode, state=state):
                        authority = memory_authority()
                        controller = FakeController(authority)
                        gate = gate_request(mode, authorized=True)
                        if level == 'L0':
                            result = controller.start(
                                sample_plan(), 'read_materials', PRINCIPAL,
                                NOW, mode=mode, gate_request=gate)
                            self.assertEqual(result['decision'], 'ALLOW')
                            self.assertEqual(result['reason'],
                                             'READ_ONLY_ALLOWED')
                            self.assertEqual(controller.started_jobs, [])
                            continue
                        if level == 'L3':
                            result = controller.start(
                                sample_plan(), 'host_direct', PRINCIPAL, NOW,
                                mode=mode, gate_request=gate)
                            self.assertEqual(result['decision'], 'BLOCKED')
                            self.assertEqual(result['reason'],
                                             'FORBIDDEN_ACTION')
                            self.assertEqual(controller.started_jobs, [])
                            continue
                        if level == 'L1':
                            plan = sample_plan()
                            action = 'test'
                            requested_scope = None
                            fresh_scope = None
                            if state == 'missing':
                                pass
                            elif state == 'valid':
                                issue(authority, plan)
                            elif state == 'expired':
                                issue(authority, plan, expires_at=NOW)
                            elif state == 'revoked':
                                grant = issue(authority, plan)
                                authority.revoke_grant(grant['grant_id'])
                            elif state == 'wrong_user':
                                issue(authority, plan, principal='bob')
                            elif state == 'wrong_run':
                                issue(authority, sample_plan(
                                    run_id='20261220-090909'))
                            elif state == 'changed_plan':
                                issue(authority, sample_plan(
                                    recipe_id='ctest-approved-v2'))
                            elif state == 'replay':
                                issue(authority, plan)
                            expected_reason = {
                                'missing': 'GRANT_REQUIRED',
                                'valid': 'TASK_AUTHORIZED',
                                'expired': 'GRANT_EXPIRED',
                                'revoked': 'GRANT_REVOKED',
                                'wrong_user': 'PRINCIPAL_MISMATCH',
                                'wrong_run': 'RUN_MISMATCH',
                                'changed_plan': 'PLAN_CHANGED',
                                'replay': 'GRANT_ALREADY_CONSUMED',
                            }[state]
                            result = controller.start(
                                plan, action, PRINCIPAL, NOW, mode=mode,
                                gate_request=gate,
                                requested_scope=requested_scope)
                            if state == 'replay':
                                self.assertEqual(result['decision'], 'ALLOW')
                                self.assertEqual(len(controller.started_jobs), 1)
                                result = controller.start(
                                    plan, action, PRINCIPAL, NOW, mode=mode,
                                    gate_request=gate)
                                self.assertEqual(result['decision'],
                                                 'NEED_AUTHORIZATION')
                                self.assertEqual(result['reason'],
                                                 expected_reason)
                                self.assertEqual(len(controller.started_jobs), 1)
                                continue
                            expected = ('ALLOW' if state == 'valid'
                                        else 'NEED_AUTHORIZATION')
                            self.assertEqual(result['decision'], expected)
                            self.assertEqual(result['reason'], expected_reason)
                            expected_jobs = 1 if state == 'valid' else 0
                            self.assertEqual(len(controller.started_jobs),
                                             expected_jobs)
                            continue
                        # L2: every valid L2 approval also rechecks L1 on the
                        # same, newly approved plan.
                        plan = larger_plan()
                        action = 'fetch_dependencies'
                        scope = l2_scope(plan)
                        issue(authority, plan, actions=('build', 'test'))
                        if state == 'missing':
                            pass
                        elif state == 'valid':
                            issue(authority, plan,
                                  actions=('fetch_dependencies',), level='L2',
                                  scope=scope)
                        elif state == 'expired':
                            issue(authority, plan,
                                  actions=('fetch_dependencies',), level='L2',
                                  scope=scope, expires_at=NOW)
                        elif state == 'revoked':
                            grant = issue(
                                authority, plan,
                                actions=('fetch_dependencies',), level='L2',
                                scope=scope)
                            authority.revoke_grant(grant['grant_id'])
                        elif state == 'wrong_user':
                            issue(authority, plan,
                                  actions=('fetch_dependencies',), level='L2',
                                  scope=scope, principal='bob')
                        elif state == 'wrong_run':
                            issue(authority, larger_plan(
                                      run_id='20261220-090909'),
                                  actions=('fetch_dependencies',), level='L2',
                                  scope=scope)
                        elif state == 'changed_plan':
                            issue(authority, sample_plan(),
                                  actions=('fetch_dependencies',), level='L2',
                                  scope={
                                      'image_digest': IMAGE_DIGEST,
                                      'network': ['pypi.org'],
                                      'dependencies': ['zlib'],
                                      'budget': sample_plan()['limits'],
                                  })
                        elif state == 'replay':
                            issue(authority, plan,
                                  actions=('fetch_dependencies',), level='L2',
                                  scope=scope)
                        expected_reason = {
                            'missing': 'GRANT_REQUIRED',
                            'valid': 'TASK_AUTHORIZED',
                            'expired': 'GRANT_EXPIRED',
                            'revoked': 'GRANT_REVOKED',
                            'wrong_user': 'PRINCIPAL_MISMATCH',
                            'wrong_run': 'RUN_MISMATCH',
                            'changed_plan': 'PLAN_CHANGED',
                            'replay': 'GRANT_ALREADY_CONSUMED',
                        }[state]
                        result = controller.start(
                            plan, action, PRINCIPAL, NOW, mode=mode,
                            gate_request=gate, requested_scope=scope)
                        if state == 'replay':
                            self.assertEqual(result['decision'], 'ALLOW')
                            self.assertEqual(len(controller.started_jobs), 1)
                            result = controller.start(
                                plan, action, PRINCIPAL, NOW, mode=mode,
                                gate_request=gate, requested_scope=scope)
                            self.assertEqual(result['decision'],
                                             'NEED_AUTHORIZATION')
                            self.assertEqual(result['reason'], expected_reason)
                            self.assertEqual(len(controller.started_jobs), 1)
                            continue
                        expected = ('ALLOW' if state == 'valid'
                                    else 'NEED_AUTHORIZATION')
                        self.assertEqual(result['decision'], expected)
                        self.assertEqual(result['reason'], expected_reason)
                        expected_jobs = 1 if state == 'valid' else 0
                        self.assertEqual(len(controller.started_jobs),
                                         expected_jobs)

    def test_missing_grant_denies_auto_even_when_gate_is_fully_authorized(self):
        authority = memory_authority()
        controller = FakeController(authority)
        gate = gate_request('auto', authorized=True,
                            environment='existing_isolated')
        self.assertEqual(policy.execution_gate(gate)['decision'], 'ALLOW')
        result = controller.start(
            sample_plan(), 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate)
        self.assertEqual(result['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(result['reason'], 'GRANT_REQUIRED')
        self.assertEqual(controller.started_jobs, [])


class AuthorityLeaseTests(unittest.TestCase):
    def test_authority_consumes_grant_once_and_rejects_replay(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan = sample_plan()
        grant = issue(authority, plan)
        result = controller.start(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(result['decision'], 'ALLOW')
        self.assertEqual(result['reason'], 'TASK_AUTHORIZED')
        self.assertEqual(result['grant_id'], grant['grant_id'])
        self.assertEqual(result['plan_digest'], ep.plan_id(plan))
        self.assertIsInstance(result['lease_id'], str)
        self.assertEqual(len(controller.started_jobs), 1)

        lease = authority.get_lease(result['lease_id'])
        self.assertEqual(lease['status'], 'ACTIVE')
        self.assertEqual(lease['grant_id'], grant['grant_id'])
        self.assertEqual(lease['principal'], PRINCIPAL)
        self.assertEqual(lease['plan_digest'], grant['plan_digest'])
        self.assertEqual(lease['actions'], ['build', 'test'])
        self.assertEqual(lease['scope'], grant['scope'])
        self.assertEqual(lease['issued_at'], NOW)
        self.assertEqual(lease['expires_at'], EXPIRES)
        self.assertFalse(authority.get_grant(grant['grant_id'])['revoked'])

        replay = controller.start(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(replay['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(replay['reason'], 'GRANT_ALREADY_CONSUMED')
        self.assertEqual(len(controller.started_jobs), 1)

        # A fresh task needs a fresh, explicitly issued grant.
        second = issue(authority, plan)
        again = controller.start(
            plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(again['decision'], 'ALLOW')
        self.assertNotEqual(again['lease_id'], result['lease_id'])
        self.assertEqual(again['grant_id'], second['grant_id'])
        self.assertEqual(len(controller.started_jobs), 2)

    def test_retries_reuse_same_lease_until_finished_or_canceled(self):
        authority = memory_authority()
        plan = sample_plan()
        grant = issue(authority, plan, actions=('build', 'test'))
        first = authority.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(first['decision'], 'ALLOW')
        lease_id = first['lease_id']
        for attempt in range(3):
            retry = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + attempt, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
            self.assertEqual(retry['decision'], 'ALLOW')
            self.assertEqual(retry['reason'], 'LEASE_RETRY_AUTHORIZED')
            self.assertEqual(retry['lease_id'], lease_id)
            self.assertEqual(retry['grant_id'], grant['grant_id'])
        # Another action explicitly listed in the same task grant is allowed
        # inside the same lease; replaying the grant is not.
        sibling = authority.authorize(
            plan, 'build', PRINCIPAL, NOW + 5, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(sibling['decision'], 'ALLOW')
        self.assertEqual(sibling['lease_id'], lease_id)
        self.assertTrue(authority.finish_lease(lease_id))
        self.assertEqual(authority.get_lease(lease_id)['status'], 'FINISHED')
        finished = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 6, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(finished['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(finished['reason'], 'LEASE_FINISHED')
        replay = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 6, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(replay['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(replay['reason'], 'GRANT_ALREADY_CONSUMED')

        # Cancellation invalidates its own lease in the same way.
        grant2 = issue(authority, plan)
        second = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 7, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(second['decision'], 'ALLOW')
        self.assertNotEqual(second['lease_id'], lease_id)
        self.assertTrue(authority.cancel_lease(second['lease_id']))
        self.assertEqual(authority.get_lease(second['lease_id'])['status'],
                         'CANCELED')
        canceled = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 8, mode='auto',
            gate_request=gate_request('auto'), lease_id=second['lease_id'])
        self.assertEqual(canceled['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(canceled['reason'], 'LEASE_CANCELED')
        self.assertNotEqual(grant2['grant_id'], grant['grant_id'])
        for missing in ('lease-missing',):
            with self.assertRaises(ApprovalError):
                authority.finish_lease(missing)
            with self.assertRaises(ApprovalError):
                authority.cancel_lease(missing)

    def test_interactive_retry_still_requires_host_confirmation(self):
        authority = memory_authority()
        plan = sample_plan()
        issue(authority, plan)
        first = authority.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='interactive',
            gate_request=gate_request('interactive', authorized=True))
        self.assertEqual(first['decision'], 'ALLOW')
        lease_id = first['lease_id']
        unconfirmed = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 1, mode='interactive',
            gate_request=gate_request('interactive', authorized=False),
            lease_id=lease_id)
        self.assertEqual(unconfirmed['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(unconfirmed['reason'],
                         policy.USER_CONFIRMATION_REQUIRED)
        confirmed = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 2, mode='interactive',
            gate_request=gate_request('interactive', authorized=True),
            lease_id=lease_id)
        self.assertEqual(confirmed['decision'], 'ALLOW')
        self.assertEqual(confirmed['lease_id'], lease_id)

    def test_revocation_invalidates_unused_grant_and_active_lease(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan = sample_plan()
        grant = issue(authority, plan)
        self.assertTrue(authority.revoke_grant(grant['grant_id']))
        self.assertTrue(authority.get_grant(grant['grant_id'])['revoked'])
        denied = controller.start(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(denied['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(denied['reason'], 'GRANT_REVOKED')
        self.assertEqual(controller.started_jobs, [])
        self.assertFalse(authority.revoke_grant('gr-does-not-exist'))

        active_grant = issue(authority, plan)
        started = controller.start(
            plan, 'build', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(started['decision'], 'ALLOW')
        lease_id = started['lease_id']
        self.assertEqual(len(controller.started_jobs), 1)
        self.assertTrue(authority.revoke_grant(active_grant['grant_id']))
        self.assertEqual(authority.get_lease(lease_id)['status'], 'REVOKED')
        retry = controller.start(
            plan, 'build', PRINCIPAL, NOW + 1, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(retry['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(retry['reason'], 'GRANT_REVOKED')
        self.assertEqual(len(controller.started_jobs), 1)

    def test_expired_grant_not_consumed_and_expired_lease_rejected(self):
        authority = memory_authority()
        plan = sample_plan()
        grant = issue(authority, plan)
        expired = authority.authorize(
            plan, 'test', PRINCIPAL, EXPIRES, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(expired['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(expired['reason'], 'GRANT_EXPIRED')
        # The failed attempt did not consume the grant; before expiry it works.
        started = authority.authorize(
            plan, 'test', PRINCIPAL, EXPIRES - 1, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(started['decision'], 'ALLOW')
        lease_id = started['lease_id']
        retry_expired = authority.authorize(
            plan, 'test', PRINCIPAL, EXPIRES, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(retry_expired['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(retry_expired['reason'], 'LEASE_EXPIRED')
        self.assertEqual(authority.get_lease(lease_id)['grant_id'],
                         grant['grant_id'])

    def test_failed_gate_does_not_consume_grant_or_create_lease(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan = sample_plan()
        issue(authority, plan)
        denied = controller.start(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto', isolation_verified=False))
        self.assertEqual(denied['decision'], 'BLOCKED')
        self.assertEqual(denied['reason'], policy.ISOLATION_UNVERIFIED)
        self.assertEqual(controller.started_jobs, [])
        self.assertIsNone(denied['lease_id'])
        allowed = controller.start(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        self.assertEqual(allowed['decision'], 'ALLOW')
        self.assertEqual(len(controller.started_jobs), 1)
        self.assertEqual(len(authority._backend._state['leases']), 1)

    def test_plan_or_scope_change_invalidates_active_lease(self):
        authority = memory_authority()
        plan = sample_plan()
        issue(authority, plan, actions=('build', 'test'))
        started = authority.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        lease_id = started['lease_id']
        self.assertEqual(started['decision'], 'ALLOW')
        changed_plan = authority.authorize(
            larger_plan(), 'test', PRINCIPAL, NOW + 1, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(changed_plan['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(changed_plan['reason'], 'PLAN_CHANGED')
        for scope in (
                {**l1_scope(plan), 'network': ['pypi.org']},
                {**l1_scope(plan), 'dependencies': ['zlib']},
                {**l1_scope(plan), 'image_digest': IMAGE_DIGEST_V2},
                {**l1_scope(plan),
                 'budget': {**plan['limits'],
                            'max_duration_seconds': 1801}}):
            with self.subTest(scope=scope):
                wider = authority.authorize(
                    plan, 'test', PRINCIPAL, NOW + 2, mode='auto',
                    gate_request=gate_request('auto'),
                    requested_scope=scope, lease_id=lease_id)
                self.assertEqual(wider['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(wider['reason'], 'SCOPE_NOT_AUTHORIZED')
        still_valid = authority.authorize(
            plan, 'test', PRINCIPAL, NOW + 3, mode='auto',
            gate_request=gate_request('auto'), lease_id=lease_id)
        self.assertEqual(still_valid['decision'], 'ALLOW')
        self.assertEqual(still_valid['lease_id'], lease_id)
        self.assertEqual(len(authority._backend._state['leases']), 1)

    def test_tampered_lease_record_is_rejected_by_pure_check(self):
        authority = memory_authority()
        plan = sample_plan()
        issue(authority, plan)
        started = authority.authorize(
            plan, 'test', PRINCIPAL, NOW, mode='auto',
            gate_request=gate_request('auto'))
        lease = authority.get_lease(started['lease_id'])
        for field, value in (('expires_at', EXPIRES + 999),
                             ('plan_digest', 'f' * 64),
                             ('status', 'FINISHED')):
            with self.subTest(field=field):
                tampered = copy.deepcopy(lease)
                tampered[field] = value
                result = xp.authorize(
                    plan, 'test', PRINCIPAL, NOW, mode='auto', lease=tampered,
                    gate_request=gate_request('auto'))
                self.assertEqual(result['decision'], 'BLOCKED')
                self.assertEqual(result['reason'], 'LEASE_TAMPERED')


class L2AuthorityReapprovalTests(unittest.TestCase):
    def test_l2_requires_separate_grant_and_fresh_l1_on_same_plan(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan_v1 = sample_plan()
        plan_v2 = larger_plan()
        scope = l2_scope(plan_v2)
        old_l1 = issue(authority, plan_v1)
        gate = gate_request('auto')
        # L1 approval for the old plan cannot cover the new L2 action.
        denied = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(denied['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(denied['reason'], 'GRANT_REQUIRED')
        self.assertEqual(controller.started_jobs, [])

        l2 = issue(authority, plan_v2, actions=('fetch_dependencies',),
                   level='L2', scope=scope)
        no_l1 = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(no_l1['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(no_l1['reason'], 'L1_APPROVAL_REQUIRED')
        self.assertEqual(controller.started_jobs, [])
        # Add the fresh L1 grant for plan_v2; only then does L2 succeed.  The
        # earlier denials did not consume the L2 grant.
        fresh_l1 = issue(authority, plan_v2)
        allowed = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(allowed['decision'], 'ALLOW')
        self.assertEqual(allowed['grant_id'], l2['grant_id'])
        self.assertEqual(allowed['level'], 'L2')
        self.assertEqual(len(controller.started_jobs), 1)
        self.assertNotEqual(allowed['lease_id'], None)

        # L2 authorization leaves the fresh L1 task grant available for the
        # actual approved build/test task on the same plan.
        build = controller.start(
            plan_v2, 'build', PRINCIPAL, NOW + 1, mode='auto',
            gate_request=gate)
        self.assertEqual(build['decision'], 'ALLOW')
        self.assertEqual(build['grant_id'], fresh_l1['grant_id'])
        self.assertEqual(len(controller.started_jobs), 2)
        # Replaying L2 without a lease is denied even though the L1 task has
        # an active lease; retrying inside the L2 lease rechecks active L1.
        replay = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW + 2, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(replay['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(replay['reason'], 'GRANT_ALREADY_CONSUMED')
        self.assertEqual(len(controller.started_jobs), 2)
        retry = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW + 2, mode='auto',
            gate_request=gate, requested_scope=scope,
            lease_id=allowed['lease_id'])
        self.assertEqual(retry['decision'], 'ALLOW')
        self.assertEqual(retry['reason'], 'LEASE_RETRY_AUTHORIZED')
        self.assertEqual(retry['lease_id'], allowed['lease_id'])
        # Closing the L1 task invalidates L2 retries that depend on it.
        authority.finish_lease(build['lease_id'])
        l1_gone = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW + 3, mode='auto',
            gate_request=gate, requested_scope=scope,
            lease_id=allowed['lease_id'])
        self.assertEqual(l1_gone['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(l1_gone['reason'], 'L1_APPROVAL_REQUIRED')
        self.assertEqual(len(controller.started_jobs), 2)

    def test_l2_scope_widening_or_new_plan_forces_new_approvals(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan_v2 = larger_plan()
        plan_v3 = deeper_plan()
        scope_v2 = l2_scope(plan_v2)
        issue(authority, plan_v2)
        issue(authority, plan_v2, actions=('fetch_dependencies',), level='L2',
              scope=scope_v2)
        gate = gate_request('auto')
        started = controller.start(
            plan_v2, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope_v2)
        self.assertEqual(started['decision'], 'ALLOW')
        lease_id = started['lease_id']
        self.assertEqual(len(controller.started_jobs), 1)
        widenings = [
            l2_scope(plan_v2, dependencies=('zlib', 'curl')),
            l2_scope(plan_v2, network=('pypi.org', 'evil.invalid')),
            l2_scope(plan_v2,
                     budget={**plan_v2['limits'],
                             'max_duration_seconds': 3601}),
            l2_scope(plan_v2, budget={**plan_v2['limits'], 'cpu_count': 5},
                     network=('pypi.org',), dependencies=('zlib',)),
            {**scope_v2, 'image_digest': IMAGE_DIGEST},
        ]
        for scope in widenings:
            with self.subTest(scope=scope):
                denied = controller.start(
                    plan_v2, 'fetch_dependencies', PRINCIPAL, NOW + 1,
                    mode='auto', gate_request=gate, requested_scope=scope,
                    lease_id=lease_id)
                self.assertEqual(denied['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(denied['reason'], 'SCOPE_NOT_AUTHORIZED')
        self.assertEqual(len(controller.started_jobs), 1)

        # The new plan needs a new L2 scope grant and a fresh L1 approval.
        scope_v3 = l2_scope(
            plan_v3, network=('pypi.org', 'files.pythonhosted.org'),
            dependencies=('openssl', 'zlib'))
        l1_v3 = issue(authority, plan_v3)
        # Keep an unconsumed v2 L2 approval to show a new plan digest is not
        # covered (the earlier v2 grant is already consumed and is a replay).
        issue(authority, plan_v2, actions=('fetch_dependencies',), level='L2',
              scope=scope_v2)
        old_l2 = controller.start(
            plan_v3, 'fetch_dependencies', PRINCIPAL, NOW + 2, mode='auto',
            gate_request=gate, requested_scope=scope_v3)
        self.assertEqual(old_l2['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(old_l2['reason'], 'PLAN_CHANGED')
        self.assertEqual(len(controller.started_jobs), 1)
        # L2 grant for the new plan, but without a fresh L1 on v3, is denied;
        # the old v2 L1 grant does not count.
        authority_v3_only = memory_authority()
        controller_v3 = FakeController(authority_v3_only)
        issue(authority_v3_only, plan_v2)
        issue(authority_v3_only, plan_v3, actions=('fetch_dependencies',),
              level='L2', scope=scope_v3)
        missing_l1 = controller_v3.start(
            plan_v3, 'fetch_dependencies', PRINCIPAL, NOW + 3, mode='auto',
            gate_request=gate, requested_scope=scope_v3)
        self.assertEqual(missing_l1['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(missing_l1['reason'], 'L1_APPROVAL_REQUIRED')
        self.assertEqual(controller_v3.started_jobs, [])
        issue(authority_v3_only, plan_v3)
        approved_v3 = controller_v3.start(
            plan_v3, 'fetch_dependencies', PRINCIPAL, NOW + 4, mode='auto',
            gate_request=gate, requested_scope=scope_v3)
        self.assertEqual(approved_v3['decision'], 'ALLOW')
        self.assertEqual(approved_v3['level'], 'L2')
        self.assertEqual(len(controller_v3.started_jobs), 1)
        self.assertNotEqual(l1_v3['grant_id'], approved_v3['grant_id'])

    def test_l2_recheck_rejects_revoked_expired_or_consumed_l1(self):
        authority = memory_authority()
        controller = FakeController(authority)
        plan = larger_plan()
        scope = l2_scope(plan)
        l1 = issue(authority, plan)
        l2 = issue(authority, plan, actions=('fetch_dependencies',), level='L2',
                   scope=scope)
        gate = gate_request('auto')
        authority.revoke_grant(l1['grant_id'])
        revoked = controller.start(
            plan, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(revoked['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(revoked['reason'], 'L1_APPROVAL_INVALID')
        # Expired L1 approval also fails the recheck.
        issue(authority, plan, expires_at=NOW)
        expired = controller.start(
            plan, 'fetch_dependencies', PRINCIPAL, NOW, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(expired['decision'], 'NEED_AUTHORIZATION')
        self.assertEqual(expired['reason'], 'L1_APPROVAL_INVALID')
        self.assertEqual(controller.started_jobs, [])
        # A consumed L1 task with no active lease is not reusable; its grant
        # remains consumed and needs a new approval.
        issue(authority, plan)
        l1_task = controller.start(
            plan, 'build', PRINCIPAL, NOW + 1, mode='auto', gate_request=gate)
        self.assertEqual(l1_task['decision'], 'ALLOW')
        authority.finish_lease(l1_task['lease_id'])
        exhausted = controller.start(
            plan, 'fetch_dependencies', PRINCIPAL, NOW + 2, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(exhausted['decision'], 'NEED_AUTHORIZATION')
        self.assertIn(exhausted['reason'],
                      ('L1_APPROVAL_INVALID', 'L1_APPROVAL_REQUIRED'))
        self.assertEqual(len(controller.started_jobs), 1)
        # The L2 grant was never consumed by the failed rechecks.
        issue(authority, plan)
        ok = controller.start(
            plan, 'fetch_dependencies', PRINCIPAL, NOW + 3, mode='auto',
            gate_request=gate, requested_scope=scope)
        self.assertEqual(ok['decision'], 'ALLOW')
        self.assertEqual(ok['grant_id'], l2['grant_id'])
        self.assertEqual(len(controller.started_jobs), 2)


class ApprovalStoreTrustTests(unittest.TestCase):
    def test_transaction_revalidates_store_directory_permissions_and_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            grant = issue(authority, plan)
            started = authority.authorize(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(started['decision'], 'ALLOW')
            lease_id = started['lease_id']

            # A directory that becomes group/world-accessible after startup
            # must stop authorizing until its private mode is restored.
            os.chmod(store, 0o755)
            denied = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
            self.assertEqual(denied['decision'], 'BLOCKED')
            self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')
            with self.assertRaises(ApprovalError) as caught:
                authority.get_grant(grant['grant_id'])
            self.assertEqual(caught.exception.code, 'APPROVAL_STORE_TAMPERED')
            os.chmod(store, 0o700)
            recovered = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 2, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
            self.assertEqual(recovered['decision'], 'ALLOW')

            # Replacing the store directory with a symlink is refused even if
            # the symlink target is a private directory.
            moved = root / 'moved-approvals'
            os.rename(store, moved)
            os.symlink(moved, store)
            try:
                denied = authority.authorize(
                    plan, 'test', PRINCIPAL, NOW + 3, mode='auto',
                    gate_request=gate_request('auto'), lease_id=lease_id)
                self.assertEqual(denied['decision'], 'BLOCKED')
                self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')
                with self.assertRaises(ApprovalError) as caught:
                    authority.get_grant(grant['grant_id'])
                self.assertEqual(caught.exception.code,
                                 'APPROVAL_STORE_TAMPERED')
            finally:
                store.unlink()
                os.rename(moved, store)

            # A different real directory at the same path has a different
            # filesystem identity and is refused as well.
            os.rename(store, moved)
            os.mkdir(store, 0o700)
            os.chmod(store, 0o700)
            try:
                denied = authority.authorize(
                    plan, 'test', PRINCIPAL, NOW + 4, mode='auto',
                    gate_request=gate_request('auto'), lease_id=lease_id)
                self.assertEqual(denied['decision'], 'BLOCKED')
                self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')
            finally:
                store.rmdir()
                os.rename(moved, store)
            self.assertEqual(authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 5, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
                ['decision'], 'ALLOW')

    def test_state_symlink_and_lock_swap_are_refused_per_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            issue(authority, plan)
            started = authority.authorize(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(started['decision'], 'ALLOW')
            lease_id = started['lease_id']
            state_path = store / 'state.json'
            lock_path = store / 'approval.lock'

            def assert_tampered(now):
                denied = authority.authorize(
                    plan, 'test', PRINCIPAL, NOW + now, mode='auto',
                    gate_request=gate_request('auto'), lease_id=lease_id)
                self.assertEqual(denied['decision'], 'BLOCKED')
                self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')

            def assert_recovered(now):
                retry = authority.authorize(
                    plan, 'test', PRINCIPAL, NOW + now, mode='auto',
                    gate_request=gate_request('auto'), lease_id=lease_id)
                self.assertEqual(retry['decision'], 'ALLOW')

            # Replacing signed state with a symlink to identical state bytes.
            saved_state = root / 'saved-state.json'
            os.rename(state_path, saved_state)
            os.symlink(saved_state, state_path)
            try:
                assert_tampered(1)
            finally:
                state_path.unlink()
                os.rename(saved_state, state_path)
            assert_recovered(2)

            # A symlink at the lock path is never followed.
            saved_lock = root / 'saved-approval.lock'
            os.rename(lock_path, saved_lock)
            os.symlink(saved_lock, lock_path)
            try:
                assert_tampered(3)
            finally:
                lock_path.unlink()
                os.rename(saved_lock, lock_path)
            assert_recovered(4)

            # A new private regular file at the lock path is a new inode and
            # cannot silently replace the pinned lock.
            os.rename(lock_path, saved_lock)
            lock_path.write_bytes(b'')
            os.chmod(lock_path, 0o600)
            try:
                assert_tampered(5)
            finally:
                lock_path.unlink()
                os.rename(saved_lock, lock_path)
            assert_recovered(6)

    def test_transaction_revalidates_key_permissions_inode_symlink_and_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            grant = issue(authority, plan)
            key_path = store / 'authority.key'
            original_key = key_path.read_bytes()
            backup = root / 'original-authority.key'

            def assert_key_tampered(now):
                denied = authority.authorize(
                    plan, 'test', PRINCIPAL, now, mode='auto',
                    gate_request=gate_request('auto'))
                self.assertEqual(denied['decision'], 'BLOCKED')
                self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')
                with self.assertRaises(ApprovalError) as caught:
                    authority.get_grant(grant['grant_id'])
                self.assertEqual(caught.exception.code,
                                 'APPROVAL_STORE_TAMPERED')

            # Permission change on the key file after startup.
            os.chmod(key_path, 0o644)
            try:
                assert_key_tampered(NOW + 1)
            finally:
                os.chmod(key_path, 0o600)
            recovered = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 2, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(recovered['decision'], 'ALLOW')
            lease_id = recovered['lease_id']

            # Same valid bytes, but a brand-new key inode.
            os.rename(key_path, backup)
            try:
                key_path.write_bytes(original_key)
                os.chmod(key_path, 0o600)
                assert_key_tampered(NOW + 3)
            finally:
                key_path.unlink()
                os.rename(backup, key_path)

            # Symlink to a private copy holding identical key bytes.
            os.rename(key_path, backup)
            decoy = root / 'decoy.key'
            decoy.write_bytes(original_key)
            os.chmod(decoy, 0o600)
            try:
                os.symlink(decoy, key_path)
                assert_key_tampered(NOW + 4)
            finally:
                key_path.unlink()
                os.rename(backup, key_path)

            # Same inode and mode, but modified key material: transactions
            # must use the originally loaded key only if the file still
            # matches its pinned identity and content.
            altered = bytes((value ^ 0xFF) for value in original_key)
            with open(key_path, 'r+b') as handle:
                handle.write(altered)
            try:
                assert_key_tampered(NOW + 5)
            finally:
                with open(key_path, 'r+b') as handle:
                    handle.write(original_key)
            self.assertEqual(authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 6, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
                ['decision'], 'ALLOW')

            # A removed key is not silently recreated or ignored.
            os.rename(key_path, backup)
            try:
                assert_key_tampered(NOW + 7)
            finally:
                os.rename(backup, key_path)
            self.assertEqual(authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 8, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
                ['decision'], 'ALLOW')

    def test_signed_file_state_rollback_is_a_documented_limitation(self):
        # Characterization test of a known, documented limitation: the HMAC
        # authenticates old signed state just as well as current state.  No
        # external monotonic anchor exists, so restoring a snapshot is not
        # detected.  This test pins that honest limitation until a deployed
        # controller can provide rollback-resistant storage.
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            first = issue(authority, plan)
            state_path = store / 'state.json'
            before_consume = state_path.read_bytes()
            started = authority.authorize(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(started['decision'], 'ALLOW')
            self.assertEqual(started['grant_id'], first['grant_id'])

            # Restore the validly signed state from before consumption.
            state_path.write_bytes(before_consume)
            os.chmod(state_path, 0o600)
            replayed = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(replayed['decision'], 'ALLOW')
            self.assertEqual(replayed['grant_id'], first['grant_id'])
            self.assertNotEqual(replayed['lease_id'], started['lease_id'])
            self.assertTrue(authority.get_grant(first['grant_id'])['revoked']
                            is False)

            # The same snapshot rollback also undoes a revocation.
            revocable = issue(authority, plan)
            before_revoke = state_path.read_bytes()
            self.assertTrue(authority.revoke_grant(revocable['grant_id']))
            denied = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 2, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(denied['decision'], 'NEED_AUTHORIZATION')
            self.assertEqual(denied['reason'], 'GRANT_REVOKED')
            state_path.write_bytes(before_revoke)
            os.chmod(state_path, 0o600)
            self.assertFalse(
                authority.get_grant(revocable['grant_id'])['revoked'])
            revived = authority.authorize(
                plan, 'test', PRINCIPAL, NOW + 3, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(revived['decision'], 'ALLOW')
            self.assertEqual(revived['grant_id'], revocable['grant_id'])

    def test_authority_contract_reports_invalid_admin_inputs_as_approval_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            store = root / 'controller-approvals'
            workspace = root / 'workspace'
            workspace.mkdir(mode=0o700)
            invalid_configurations = (
                {'store_dir': 123},
                {'store_dir': 'unsafe\x00path'},
                {'store_dir': store, 'workspace_root': object()},
                {'store_dir': store, 'workspace_root': b'/tmp'},
                {'backend': object()},
            )
            for kwargs in invalid_configurations:
                with self.subTest(configuration=kwargs):
                    with self.assertRaises(ApprovalError) as caught:
                        ApprovalAuthority(**kwargs)
                    self.assertIsInstance(caught.exception, ValueError)
                    self.assertEqual(caught.exception.code,
                                     'INVALID_AUTHORITY_CONFIGURATION')
                    self.assertFalse(store.exists())
            with self.assertRaises(ApprovalError) as caught:
                approval.FileApprovalBackend(123)
            self.assertEqual(caught.exception.code,
                             'INVALID_AUTHORITY_CONFIGURATION')

            for name, backend in (
                    ('memory', InMemoryApprovalBackend()),
                    ('file', None)):
                with self.subTest(backend=name):
                    if backend is None:
                        authority = ApprovalAuthority(store_dir=store)
                    else:
                        authority = ApprovalAuthority(backend=backend)
                    for bad_grant_id in ([], {}, {'id': 1}, None, 7, 'bad id'):
                        for method in ('get_grant', 'revoke_grant'):
                            with self.subTest(method=method,
                                              grant_id=bad_grant_id):
                                with self.assertRaises(ApprovalError) as caught:
                                    getattr(authority, method)(bad_grant_id)
                                self.assertEqual(caught.exception.code,
                                                 'INVALID_GRANT_ID')
                    for bad_lease_id in ([], {}, {'id': 1}, None, 7, 'bad id'):
                        for method in ('get_lease', 'finish_lease',
                                       'cancel_lease'):
                            with self.subTest(method=method,
                                              lease_id=bad_lease_id):
                                with self.assertRaises(ApprovalError) as caught:
                                    getattr(authority, method)(bad_lease_id)
                                self.assertEqual(caught.exception.code,
                                                 'INVALID_LEASE_ID')
                    for overrides, expected_code in (
                            ({'plan': []}, 'INVALID_PLAN'),
                            ({'actions': ['build', 'host_direct']},
                             'FORBIDDEN_ACTION'),
                            ({'expires_at': ISSUED}, 'INVALID_TIME'),
                            ({'principal': []}, 'INVALID_PRINCIPAL')):
                        arguments = {
                            'plan': sample_plan(), 'principal': PRINCIPAL,
                            'actions': ['build', 'test'], 'issued_at': ISSUED,
                            'expires_at': EXPIRES,
                        }
                        arguments.update(overrides)
                        with self.subTest(issue_error=expected_code):
                            with self.assertRaises(ApprovalError) as caught:
                                authority.issue_grant(**arguments)
                            self.assertEqual(caught.exception.code,
                                             expected_code)
                    self.assertEqual(authority._backend.transact(
                        lambda state: (len(state['grants']), None)), 0)

    def test_workspace_guard_rejects_case_aliases_and_store_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            workspace = base / 'Workspace'
            workspace.mkdir(mode=0o700)
            unsafe_descendants = [workspace, workspace / 'approvals']
            case_alias = base / 'workspace'
            if case_alias.exists() and os.path.samefile(workspace, case_alias):
                # APFS is case-insensitive by default: these spellings refer
                # to the real workspace directory even though Path.resolve()
                # preserves the caller's casing for a missing leaf.
                unsafe_descendants += [
                    case_alias,
                    case_alias / 'approvals',
                    base / 'WORKSPACE' / 'nested' / 'approvals',
                ]
            for unsafe in unsafe_descendants:
                with self.subTest(unsafe=unsafe):
                    with self.assertRaises(ApprovalError) as caught:
                        ApprovalAuthority(
                            store_dir=unsafe, workspace_root=workspace)
                    self.assertEqual(caught.exception.code,
                                     'UNSAFE_STORE_LOCATION')
                    self.assertFalse((workspace / 'approvals').exists())
                    self.assertFalse((workspace / 'nested').exists())
                    self.assertFalse((workspace / 'authority.key').exists())
                    self.assertFalse((workspace / 'state.json').exists())

            ancestor = base / 'ControllerStore'
            ancestor.mkdir(mode=0o700)
            nested_workspace = ancestor / 'Workspace'
            nested_workspace.mkdir(mode=0o700)
            unsafe_ancestors = [ancestor]
            case_ancestor = base / 'controllerstore'
            if case_ancestor.exists() and os.path.samefile(
                    ancestor, case_ancestor):
                unsafe_ancestors.append(case_ancestor)
            for unsafe in unsafe_ancestors:
                with self.subTest(unsafe_ancestor=unsafe):
                    with self.assertRaises(ApprovalError) as caught:
                        ApprovalAuthority(
                            store_dir=unsafe,
                            workspace_root=nested_workspace)
                    self.assertEqual(caught.exception.code,
                                     'UNSAFE_STORE_LOCATION')
                    self.assertFalse((ancestor / 'authority.key').exists())
                    self.assertFalse((ancestor / 'state.json').exists())
                    self.assertFalse((ancestor / 'approval.lock').exists())

    def test_file_store_persists_signed_state_and_enforces_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / 'workspace'
            workspace.mkdir(mode=0o700)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(
                store_dir=store, workspace_root=workspace)
            plan = sample_plan()
            grant = issue(authority, plan)
            controller = FakeController(authority)
            started = controller.start(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(started['decision'], 'ALLOW')
            lease_id = started['lease_id']
            self.assertEqual(len(controller.started_jobs), 1)
            self.assertEqual(stat.S_IMODE(os.stat(store).st_mode), 0o700)
            for name in ('state.json', 'authority.key', 'approval.lock'):
                path = store / name
                self.assertTrue(path.is_file(), name)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600,
                                 name)
            self.assertEqual(len((store / 'authority.key').read_bytes()), 32)

            # A new controller object with the same key/store observes the
            # consumed grant and the active lease.
            reopened = ApprovalAuthority(
                store_dir=store, workspace_root=workspace)
            controller2 = FakeController(reopened)
            replay = controller2.start(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(replay['decision'], 'NEED_AUTHORIZATION')
            self.assertEqual(replay['reason'], 'GRANT_ALREADY_CONSUMED')
            self.assertEqual(controller2.started_jobs, [])
            retry = reopened.authorize(
                plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
            self.assertEqual(retry['decision'], 'ALLOW')
            self.assertEqual(retry['lease_id'], lease_id)
            self.assertEqual(reopened.get_grant(grant['grant_id']),
                             authority.get_grant(grant['grant_id']))
            self.assertTrue(reopened.finish_lease(lease_id))
            closed = reopened.authorize(
                plan, 'test', PRINCIPAL, NOW + 2, mode='auto',
                gate_request=gate_request('auto'), lease_id=lease_id)
            self.assertEqual(closed['decision'], 'NEED_AUTHORIZATION')
            self.assertEqual(closed['reason'], 'LEASE_FINISHED')

            # A store inside the project workspace is refused outright.
            for unsafe in (workspace, workspace / 'approvals'):
                with self.subTest(unsafe=unsafe):
                    with self.assertRaises(ApprovalError) as caught:
                        ApprovalAuthority(
                            store_dir=unsafe, workspace_root=workspace)
                    self.assertEqual(caught.exception.code,
                                     'UNSAFE_STORE_LOCATION')
                    self.assertFalse((workspace / 'approvals').exists())
            # Group/world-accessible controller storage is refused.
            insecure = root / 'insecure-store'
            insecure.mkdir(mode=0o755)
            os.chmod(insecure, 0o755)
            with self.assertRaises(ApprovalError) as caught:
                ApprovalAuthority(store_dir=insecure)
            self.assertEqual(caught.exception.code,
                             'UNSAFE_STORE_PERMISSIONS')

    def test_tampered_store_records_or_injected_grant_are_blocked(self):
        for attack in ('extend_grant', 'inject_grant', 'reactivate_lease'):
            with self.subTest(attack=attack):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    store = root / 'controller-approvals'
                    authority = ApprovalAuthority(store_dir=store)
                    plan = sample_plan()
                    grant = issue(authority, plan)
                    state_path = store / 'state.json'
                    controller = FakeController(authority)
                    lease_id = None
                    if attack == 'reactivate_lease':
                        started = controller.start(
                            plan, 'test', PRINCIPAL, NOW, mode='auto',
                            gate_request=gate_request('auto'))
                        self.assertEqual(started['decision'], 'ALLOW')
                        lease_id = started['lease_id']
                        self.assertTrue(authority.finish_lease(lease_id))
                        controller = FakeController(authority)
                    document = json.loads(state_path.read_text('utf-8'))
                    if attack == 'extend_grant':
                        document['grants'][grant['grant_id']]['expires_at'] = (
                            EXPIRES + 10_000)
                    elif attack == 'inject_grant':
                        injected = make_grant(
                            plan, grant_id='gr-self-signed',
                            expires_at=EXPIRES + 10_000)
                        document['grants']['gr-self-signed'] = injected
                    else:
                        document['leases'][lease_id]['status'] = 'ACTIVE'
                    state_path.write_text(
                        json.dumps(document, sort_keys=True), encoding='utf-8')
                    os.chmod(state_path, 0o600)
                    if attack == 'reactivate_lease':
                        result = controller.start(
                            plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
                            gate_request=gate_request('auto'),
                            lease_id=lease_id)
                    else:
                        result = controller.start(
                            plan, 'test', PRINCIPAL, NOW, mode='auto',
                            gate_request=gate_request('auto'))
                    self.assertEqual(result['decision'], 'BLOCKED')
                    self.assertEqual(result['reason'],
                                     'APPROVAL_STORE_TAMPERED')
                    self.assertEqual(controller.started_jobs, [])
                    # Trusted admin operations also fail closed on corruption.
                    with self.assertRaises(ApprovalError):
                        issue(authority, plan)

    def test_workspace_json_env_yes_and_agent_booleans_are_not_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / 'workspace'
            run_dir = workspace / '.report-to-crash-verify' / 'runs' / RUN_ID
            (run_dir / 'execution').mkdir(parents=True, mode=0o700)
            plan = sample_plan()
            # A perfectly shaped record from a different authority/key:
            # valid-looking workspace JSON and environment values must not be
            # read by the real controller-side authority.
            forged_authority = memory_authority()
            forged = issue(forged_authority, plan, expires_at=EXPIRES + 9999)
            forged_text = json.dumps(forged, sort_keys=True)
            for target in (
                    workspace / 'approval.json',
                    workspace / '.report-to-crash-verify' / 'approval.json',
                    run_dir / 'execution' / 'approval.json',
                    run_dir / 'execution' / 'grants.json'):
                target.write_text(forged_text, encoding='utf-8')
                os.chmod(target, 0o600)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(
                store_dir=store, workspace_root=workspace)
            controller = FakeController(authority)
            environment = {
                'RTC_APPROVAL': forged_text,
                'RTC_APPROVAL_TOKEN': forged['record_digest'],
                'RTC_APPROVAL_GRANT': forged_text,
                'RTC_APPROVAL_AUTO': '1',
                'RTC_APPROVAL_YES': 'yes',
                'RTC_APPROVAL_STORE': str(workspace / 'approval.json'),
                'RTC_APPROVALS_DIR': str(workspace),
            }
            with mock.patch.dict(os.environ, environment, clear=False):
                denied = controller.start(
                    plan, 'test', PRINCIPAL, NOW, mode='auto',
                    gate_request=gate_request('auto', authorized=True))
                self.assertEqual(denied['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(denied['reason'], 'GRANT_REQUIRED')
                self.assertEqual(controller.started_jobs, [])
                pure = xp.authorize(
                    plan, 'test', PRINCIPAL, NOW, mode='auto', grant=None,
                    gate_request=gate_request('auto', authorized=True))
                self.assertEqual(pure['decision'], 'NEED_AUTHORIZATION')
                self.assertEqual(pure['reason'], 'GRANT_REQUIRED')
                # Approve/execute/grant are not CLI commands and --yes is not
                # accepted.  The CLI cannot manufacture controller approval.
                parser = rtc.build_parser()
                for argv in (
                        ['approve', '--run', RUN_ID, '--plan-id', 'a' * 64],
                        ['execute', '--run', RUN_ID, '--plan-id', 'a' * 64],
                        ['grant', '--run', RUN_ID, '--principal', PRINCIPAL],
                        ['plan', '--run', RUN_ID, '--project', str(workspace),
                         '--profile', 'quick', '--yes']):
                    with self.subTest(argv=argv):
                        out = io.StringIO()
                        code = rtc.main(argv, stdout=out)
                        self.assertEqual(code, rtc.EXIT_INPUT)
                        reply = json.loads(out.getvalue())
                        self.assertFalse(reply['success'])
                        self.assertEqual(reply['errors'][0]['code'],
                                         'BAD_ARGUMENTS')
                self.assertFalse((store / 'state.json').exists())
            # The forged in-memory authority itself never saw a job from the
            # real controller, and the real store still has no grants.
            self.assertEqual(controller.started_jobs, [])

    def test_atomic_single_consumption_under_threads_with_file_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            issue(authority, plan)
            controller = FakeController(authority)
            workers = 8
            barrier = threading.Barrier(workers)

            def attempt(_index):
                barrier.wait(timeout=10)
                return controller.start(
                    plan, 'test', PRINCIPAL, NOW, mode='auto',
                    gate_request=gate_request('auto'))

            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(attempt, range(workers)))
            allowed = [item for item in results
                       if item['decision'] == policy.ALLOW]
            denied = [item for item in results
                      if item['decision'] == policy.NEED_AUTHORIZATION]
            self.assertEqual(len(allowed), 1, results)
            self.assertEqual(len(denied), workers - 1, results)
            for item in denied:
                self.assertEqual(item['reason'], 'GRANT_ALREADY_CONSUMED')
            self.assertEqual(len(controller.started_jobs), 1)
            document = json.loads(
                (store / 'state.json').read_text('utf-8'))
            self.assertEqual(len(document['leases']), 1)
            self.assertEqual(len(document['consumed']), 1)
            lease = next(iter(document['leases'].values()))
            self.assertEqual(lease['lease_id'], allowed[0]['lease_id'])

    def test_terminal_lease_cannot_reopen_and_insecure_state_permissions_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / 'controller-approvals'
            authority = ApprovalAuthority(store_dir=store)
            plan = sample_plan()
            issue(authority, plan)
            controller = FakeController(authority)
            started = controller.start(
                plan, 'test', PRINCIPAL, NOW, mode='auto',
                gate_request=gate_request('auto'))
            self.assertEqual(started['decision'], 'ALLOW')
            self.assertTrue(authority.finish_lease(started['lease_id']))
            finished = authority.get_lease(started['lease_id'])
            with self.assertRaises(xp.ExecutionPolicyError):
                xp.with_lease_status(finished, 'ACTIVE')
            # A group/world-readable signed state is no longer private
            # controller storage and must not authorize anything.
            os.chmod(store / 'state.json', 0o644)
            blocked = FakeController(authority)
            denied = blocked.start(
                plan, 'test', PRINCIPAL, NOW + 1, mode='auto',
                gate_request=gate_request('auto'),
                lease_id=started['lease_id'])
            self.assertEqual(denied['decision'], 'BLOCKED')
            self.assertEqual(denied['reason'], 'APPROVAL_STORE_TAMPERED')
            self.assertEqual(blocked.started_jobs, [])


if __name__ == '__main__':
    unittest.main()

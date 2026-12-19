import copy
import json
import unittest

import policy
import scheduler
import state
import verdict


def make_fingerprint():
    return state.fingerprint(
        input_report_digest='sha256:input',
        source_revision='source-v1',
        working_tree_digest='sha256:worktree',
        build_config_digest='sha256:build-config',
        environment_digest='sha256:environment',
        skill_version='1.0.0',
        config_version='1',
    )


def make_state(*finding_ids):
    document = state.new_state(run_id='RUN-001', fingerprint=make_fingerprint())
    for finding_id in finding_ids or ('FIND-001',):
        state.add_finding(document, finding_id)
    return document


def complete_both_branches(document, finding_id):
    state.complete_stage(document, finding_id, 'static',
                         refs=[f'findings/{finding_id}/static/result.json'])
    state.complete_stage(document, finding_id, 'dynamic',
                         refs=[f'findings/{finding_id}/dynamic/result.json'])


def allow_gates(*finding_ids, reason='USER_SPECIFIED_ISOLATED'):
    """Return valid ALLOW gate decision records keyed by finding."""
    if not finding_ids:
        finding_ids = ('FIND-001',)
    return {
        finding_id: {'decision': policy.ALLOW, 'reason': reason}
        for finding_id in finding_ids
    }


class NextActionTests(unittest.TestCase):
    def test_contract_examples(self):
        self.assertEqual(
            scheduler.next_action('RUNNING', 'COMPLETED', False, 0), 'WAIT')
        self.assertEqual(
            scheduler.next_action('FAILED', 'COMPLETED', True, 1),
            'INCONCLUSIVE')

    def test_terminal_statuses_and_one_review_bound(self):
        for left in ('COMPLETED', 'FAILED', 'SKIPPED'):
            for right in ('COMPLETED', 'FAILED', 'SKIPPED'):
                with self.subTest(left=left, right=right):
                    limitations = {
                        branch: 'recorded terminal limitation'
                        for branch, value in (('static', left),
                                              ('dynamic', right))
                        if value in ('FAILED', 'SKIPPED')
                    }
                    self.assertEqual(
                        scheduler.next_action(left, right, False, 0,
                                              limitations=limitations),
                        'DECIDE')
                    self.assertEqual(
                        scheduler.next_action(left, right, True, 0,
                                              limitations=limitations),
                        'REVIEW')
                    self.assertEqual(
                        scheduler.next_action(left, right, True, 1,
                                              limitations=limitations),
                        'INCONCLUSIVE')

    def test_terminal_limitations_required_before_decide(self):
        for terminal in ('FAILED', 'SKIPPED'):
            for left, right in ((terminal, 'COMPLETED'),
                                ('COMPLETED', terminal),
                                (terminal, terminal)):
                by_branch = {
                    'static': 'static source unavailable',
                    'dynamic': 'approved test entry unavailable',
                }
                limitations = {
                    branch: by_branch[branch]
                    for branch, status in (('static', left),
                                           ('dynamic', right))
                    if status == terminal
                }
                with self.subTest(left=left, right=right):
                    self.assertEqual(
                        scheduler.next_action(left, right, False, 0),
                        'BLOCKED')
                    self.assertEqual(
                        scheduler.next_action(left, right, False, 0,
                                              limitations=limitations),
                        'DECIDE')
                    # An unresolved review path still reports the review
                    # outcome instead of being hidden by the missing text.
                    self.assertEqual(
                        scheduler.next_action(left, right, True, 0),
                        'REVIEW')
                    self.assertEqual(
                        scheduler.next_action(left, right, True, 1),
                        'INCONCLUSIVE')

    def test_completed_branches_need_no_limitation(self):
        self.assertEqual(
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 0),
            'DECIDE')
        self.assertEqual(
            scheduler.next_action('COMPLETED', 'BLOCKED', False, 0),
            'BLOCKED')

    def test_invalid_limitations_raise_before_shortcuts(self):
        for bad in ([], 'static', {'static': ''}, {'static': '   '},
                    {'static': None}, {'static': 3},
                    {'other': 'reason'}, {'static': 'ok', 'extra': 'no'}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    scheduler.next_action(
                        'COMPLETED', 'COMPLETED', False, 0,
                        limitations=bad)
                with self.assertRaises(ValueError):
                    scheduler.next_action(
                        'RUNNING', 'COMPLETED', False, 0,
                        limitations=bad)

    def test_nonterminal_statuses_wait(self):
        for waiting in ('PENDING', 'RUNNING', 'INTERRUPTED'):
            for left, right in ((waiting, 'COMPLETED'),
                                ('COMPLETED', waiting),
                                (waiting, 'FAILED')):
                with self.subTest(waiting=waiting, left=left, right=right):
                    self.assertEqual(
                        scheduler.next_action(left, right, True, 1), 'WAIT')
                    self.assertEqual(
                        scheduler.next_action(left, right, False, 0), 'WAIT')

    def test_blocked_is_distinct_and_awaits_user(self):
        for left, right in (('BLOCKED', 'COMPLETED'),
                            ('COMPLETED', 'BLOCKED'),
                            ('BLOCKED', 'RUNNING'),
                            ('BLOCKED', 'FAILED')):
            with self.subTest(left=left, right=right):
                self.assertEqual(
                    scheduler.next_action(left, right, False, 1), 'BLOCKED')

    def test_invalid_statuses_raise(self):
        bad_statuses = ('complete', 'COMPLETE', 'RUNNING ', None, True, 1)
        for bad in bad_statuses:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    scheduler.next_action(bad, 'COMPLETED', False, 0)
                with self.assertRaises(ValueError):
                    scheduler.next_action('COMPLETED', bad, False, 0)
        with self.assertRaises(ValueError):
            scheduler.next_action('RUNNING', 'COMPLETED', False, 0,
                                  evidence_conflict='no')
        with self.assertRaises(ValueError):
            scheduler.next_action('RUNNING', 'COMPLETED', False, 0,
                                  review_reasons=('NOT_A_REASON',))

    def test_conflict_and_review_reasons_never_decide(self):
        for reviews, expected in ((0, 'REVIEW'), (1, 'INCONCLUSIVE')):
            with self.subTest(reviews=reviews):
                self.assertEqual(
                    scheduler.next_action(
                        'COMPLETED', 'COMPLETED', False, reviews,
                        evidence_conflict=True),
                    expected)
                self.assertEqual(
                    scheduler.next_action(
                        'COMPLETED', 'COMPLETED', False, reviews,
                        review_reasons=('EVIDENCE_CONFLICT',)),
                    expected)
                self.assertEqual(
                    scheduler.next_action(
                        'COMPLETED', 'COMPLETED', False, reviews,
                        review_reasons=('VERSION_MISMATCH',
                                        'INVALID_EVIDENCE_REFERENCE')),
                    expected)
                for reason in verdict.REVIEW_REASONS:
                    self.assertEqual(
                        scheduler.next_action(
                            'COMPLETED', 'COMPLETED', False, reviews,
                            review_reasons=(reason,)),
                        expected)

    def test_conflicting_assessment_is_never_auto_confirmed(self):
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': True,
            'review_reasons': ['EVIDENCE_CONFLICT'],
        }
        self.assertEqual(
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                  assessment=assessment),
            'REVIEW')
        self.assertEqual(
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 1,
                                  assessment=assessment),
            'INCONCLUSIVE')
        clean = {'verdict': 'REPRODUCED', 'evidence_conflict': False}
        self.assertEqual(
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                  assessment=clean),
            'DECIDE')
        with self.assertRaises(ValueError):
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                  assessment={'verdict': 'REPRODUCED'})
        with self.assertRaises(ValueError):
            scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                  assessment={'verdict': 'NOPE',
                                              'evidence_conflict': False})

    def test_invalid_flags_and_review_counts_raise(self):
        for unresolved in (1, 0, None, 'yes'):
            with self.subTest(unresolved=unresolved):
                with self.assertRaises(ValueError):
                    scheduler.next_action('COMPLETED', 'COMPLETED',
                                          unresolved, 0)
        for reviews in (-1, 2, True, False, 0.0, '1', None):
            with self.subTest(reviews=reviews):
                with self.assertRaises(ValueError):
                    scheduler.next_action('COMPLETED', 'COMPLETED',
                                          False, reviews)

    def test_validation_happens_before_blocked_and_wait(self):
        with self.assertRaises(ValueError):
            scheduler.next_action('BLOCKED', 'COMPLETED', False, 0,
                                  evidence_conflict=1)
        with self.assertRaises(ValueError):
            scheduler.next_action('RUNNING', 'COMPLETED', False, 0,
                                  review_reasons=[''])

    def test_final_decision_delegates_to_verdict_rules(self):
        result = scheduler.final_decision(
            'CONFIRMED',
            {'verdict': 'REPRODUCED', 'evidence_conflict': False},
            reviews=1)
        self.assertEqual(set(result), {
            'verdict', 'basis', 'review_required', 'review_reasons',
            'missing_info'})
        self.assertEqual(result['verdict'], 'CONFIRMED')
        self.assertEqual(result['basis'], 'BOTH')
        self.assertFalse(result['review_required'])

    def test_final_decision_escalates_conflict_once(self):
        assessment = {'verdict': 'REPRODUCED',
                      'evidence_conflict': True,
                      'review_reasons': ['EVIDENCE_CONFLICT']}
        first = scheduler.final_decision(
            'CONFIRMED', assessment, reviews=0,
            missing_info=['independent reproduction log'])
        self.assertEqual(first['verdict'], 'REVIEW')
        self.assertEqual(first['basis'], 'NONE')
        self.assertTrue(first['review_required'])
        self.assertEqual(first['missing_info'],
                         ['independent reproduction log'])
        second = scheduler.final_decision(
            'CONFIRMED', assessment, reviews=1,
            missing_info=['independent reproduction log'])
        self.assertEqual(second['verdict'], 'INCONCLUSIVE')
        self.assertEqual(second['basis'], 'NONE')
        self.assertFalse(second['review_required'])
        self.assertEqual(second['missing_info'],
                         ['independent reproduction log'])
        third = scheduler.final_decision(
            'CONFIRMED', assessment, reviews=1,
            missing_info=['independent reproduction log'])
        self.assertEqual(second, third)

    def test_final_decision_matrix_conflict_and_invalid_reviews(self):
        result = scheduler.final_decision(
            'FALSE_POSITIVE',
            {'verdict': 'REPRODUCED', 'evidence_conflict': False},
            reviews=0)
        self.assertEqual(result['verdict'], 'REVIEW')
        result = scheduler.final_decision(
            'FALSE_POSITIVE',
            {'verdict': 'REPRODUCED', 'evidence_conflict': False},
            reviews=1)
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['basis'], 'NONE')
        with self.assertRaises(ValueError):
            scheduler.final_decision(
                'CONFIRMED',
                {'verdict': 'REPRODUCED', 'evidence_conflict': False},
                reviews=2)
        with self.assertRaises(ValueError):
            scheduler.final_decision(
                'CONFIRMED',
                {'verdict': 'REPRODUCED', 'evidence_conflict': False},
                reviews=True)
        gaps = ['missing log']
        result = scheduler.final_decision(
            'CONFIRMED',
            {'verdict': 'REPRODUCED', 'evidence_conflict': False},
            reviews=1, missing_info=gaps)
        result['missing_info'].append('local change')
        self.assertEqual(gaps, ['missing log'])

    def test_final_decision_handles_unavailable_branches_without_inventing_verdicts(self):
        assessment = {'verdict': 'REPRODUCED', 'evidence_conflict': False}
        result = scheduler.final_decision(
            None, assessment, reviews=0,
            missing_info=['static branch failed'],
            limitations={'static': 'source snapshot unavailable'},
            branch_statuses={'static': 'FAILED'})
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['basis'], 'NONE')
        self.assertFalse(result['review_required'])
        self.assertIn('static branch failed', result['missing_info'])
        self.assertIn('source snapshot unavailable', result['missing_info'])

        dynamic_missing = scheduler.final_decision(
            'CONFIRMED',
            {'verdict': None, 'evidence_conflict': False},
            missing_info=['dynamic branch skipped'],
            limitations={'dynamic': 'approved test entry unavailable'},
            branch_statuses={'dynamic': 'SKIPPED'})
        self.assertEqual(dynamic_missing['verdict'], 'INCONCLUSIVE')
        self.assertEqual(dynamic_missing['basis'], 'NONE')
        self.assertIn('dynamic branch skipped',
                      dynamic_missing['missing_info'])
        self.assertIn('approved test entry unavailable',
                      dynamic_missing['missing_info'])

        no_assessment = scheduler.final_decision('CONFIRMED', None)
        self.assertEqual(no_assessment['verdict'], 'INCONCLUSIVE')
        self.assertEqual(no_assessment['basis'], 'NONE')
        self.assertFalse(no_assessment['review_required'])

        with self.assertRaises(ValueError):
            scheduler.final_decision(
                'CONFIRMED', assessment,
                limitations={'static': 'source snapshot unavailable'},
                branch_statuses={'static': 'FAILED'})

    def test_final_decision_does_not_claim_unavailable_independent_review(self):
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': True,
            'review_reasons': ['EVIDENCE_CONFLICT'],
        }
        for reviews in (0, 1):
            with self.subTest(reviews=reviews):
                result = scheduler.final_decision(
                    'CONFIRMED', assessment, reviews=reviews,
                    missing_info=['missing counter-evidence review'],
                    independent_review_available=False)
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                self.assertEqual(result['basis'], 'NONE')
                self.assertFalse(result['review_required'])
                self.assertEqual(result['review_reasons'],
                                 ['EVIDENCE_CONFLICT'])
                self.assertIsInstance(result['review_reasons'], list)
                self.assertIn('missing counter-evidence review',
                              result['missing_info'])
                self.assertIn('INDEPENDENT_REVIEW_UNAVAILABLE',
                              result['missing_info'])

        not_review = scheduler.final_decision(
            'CONFIRMED',
            {'verdict': 'REPRODUCED', 'evidence_conflict': False},
            independent_review_available=False)
        self.assertEqual(not_review['verdict'], 'CONFIRMED')
        self.assertEqual(not_review['basis'], 'BOTH')

        for bad in (0, 1, 'no', None):
            with self.assertRaises(ValueError):
                scheduler.final_decision(
                    'CONFIRMED', assessment,
                    independent_review_available=bad)


class LimitTests(unittest.TestCase):
    def test_defaults_and_lower_platform_and_global_caps(self):
        self.assertEqual(scheduler.validate_limits(), {
            'max_agents': 4,
            'max_parallel_findings': 3,
            'max_parallel_builds': 1,
            'max_parallel_tests': 1,
            'max_parallel_judges': 2,
        })
        lowered = scheduler.validate_limits(
            {'max_agents': 3},
            platform_limits={'max_agents': 2, 'max_parallel_findings': 1},
            global_limits={'max_parallel_builds': 0,
                           'max_parallel_tests': 0,
                           'max_parallel_judges': 1})
        self.assertEqual(lowered['max_agents'], 2)
        self.assertEqual(lowered['max_parallel_findings'], 1)
        self.assertEqual(lowered['max_parallel_builds'], 0)
        self.assertEqual(lowered['max_parallel_tests'], 0)
        self.assertEqual(lowered['max_parallel_judges'], 1)
        # Limits are upper bounds only; no layer can raise a default.
        raised = scheduler.validate_limits(
            {'max_agents': 99}, platform_limits={'max_agents': 100})
        self.assertEqual(raised['max_agents'], 4)

    def test_zero_is_valid_and_booleans_and_other_types_are_invalid(self):
        for key in scheduler.DEFAULT_LIMITS:
            with self.subTest(key=key):
                self.assertEqual(scheduler.validate_limits({key: 0})[key], 0)
                for bad in (True, False, -1, 1.0, '1', None):
                    with self.assertRaises(ValueError):
                        scheduler.validate_limits({key: bad})
                with self.assertRaises(ValueError):
                    scheduler.validate_limits(platform_limits={key: True})
                with self.assertRaises(ValueError):
                    scheduler.validate_limits(global_limits={key: False})
        for bad in ([], 'limits', {'unknown': 1}):
            with self.assertRaises(ValueError):
                scheduler.validate_limits(bad)
        with self.assertRaises(ValueError):
            scheduler.validate_limits(platform_limits={'nope': 1})
        with self.assertRaises(ValueError):
            scheduler.validate_limits(global_limits={'nope': 1})
        # validate_limits returns a fresh object every time.
        first = scheduler.validate_limits()
        first['max_agents'] = 0
        self.assertEqual(scheduler.validate_limits()['max_agents'], 4)


class JobPlanTests(unittest.TestCase):
    def test_job_shape_and_static_dynamic_isolation(self):
        document = make_state('FIND-001')
        gates = allow_gates()
        jobs = scheduler.jobs_for_state(document, gate_decisions=gates)
        self.assertEqual([job['kind'] for job in jobs],
                         ['static', 'build', 'test'])
        self.assertEqual([job['id'] for job in jobs], [
            'FIND-001:static', 'FIND-001:build', 'FIND-001:test'])
        for job in jobs:
            self.assertEqual(set(job), {
                'id', 'finding_id', 'kind', 'stage', 'depends_on',
                'context_scope', 'inputs'})
            self.assertEqual(job['finding_id'], 'FIND-001')
            self.assertIsInstance(job['depends_on'], list)
            self.assertIsInstance(job['inputs'], list)
        static_job = next(job for job in jobs if job['kind'] == 'static')
        build_job = next(job for job in jobs if job['kind'] == 'build')
        test_job = next(job for job in jobs if job['kind'] == 'test')
        self.assertEqual(static_job['stage'], 'static')
        self.assertEqual(build_job['stage'], 'dynamic')
        self.assertEqual(test_job['stage'], 'dynamic')
        self.assertEqual(static_job['depends_on'], [])
        self.assertEqual(test_job['depends_on'], ['FIND-001:build'])
        self.assertEqual(static_job['context_scope'], 'STATIC_REVIEWER')
        self.assertEqual(build_job['context_scope'], 'TEST_REVIEWER')
        self.assertEqual(test_job['context_scope'], 'TEST_REVIEWER')
        self.assertNotEqual(static_job['context_scope'],
                            test_job['context_scope'])
        self.assertFalse(any('dynamic/result.json' in item
                             for item in static_job['inputs']))
        self.assertFalse(any('static/result.json' in item
                             for item in test_job['inputs']))
        self.assertEqual(
            jobs, scheduler.jobs_for_state(document, gate_decisions=gates))

    def test_judge_waits_for_both_branches_and_report_for_judge(self):
        document = make_state('FIND-001')
        gates = allow_gates()
        kinds = lambda: [job['kind']
                         for job in scheduler.jobs_for_state(
                             document, gate_decisions=gates)]
        self.assertNotIn('judge', kinds())
        self.assertNotIn('report', kinds())
        state.complete_stage(document, 'FIND-001', 'static',
                             refs=['findings/FIND-001/static/result.json'])
        self.assertNotIn('judge', kinds())
        state.complete_stage(document, 'FIND-001', 'dynamic',
                             refs=['findings/FIND-001/dynamic/result.json'])
        self.assertIn('judge', kinds())
        self.assertNotIn('report', kinds())
        judge_job = next(job for job in scheduler.jobs_for_state(
                             document, gate_decisions=gates)
                         if job['kind'] == 'judge')
        self.assertEqual(judge_job['context_scope'], 'JUDGE')
        self.assertIn('static/result.json', judge_job['inputs'])
        self.assertIn('dynamic/result.json', judge_job['inputs'])
        state.complete_stage(document, 'FIND-001', 'judge',
                             refs=['findings/FIND-001/verdict.json'])
        self.assertIn('report', kinds())
        report_job = next(job for job in scheduler.jobs_for_state(
                              document, gate_decisions=gates)
                          if job['kind'] == 'report')
        self.assertEqual(report_job['context_scope'], 'REPORT')
        self.assertIn('verdict.json', report_job['inputs'])

    def test_build_must_complete_before_test_is_selected(self):
        document = make_state('FIND-001')
        gates = allow_gates()
        first = scheduler.schedule(document, gate_decisions=gates)
        self.assertNotIn('test', [job['kind'] for job in first['start']])
        self.assertIn('build', [job['kind'] for job in first['start']])
        second = scheduler.schedule(
            document, completed={'FIND-001:build'}, gate_decisions=gates)
        self.assertIn('test', [job['kind'] for job in second['start']])
        self.assertNotIn('build', [job['kind'] for job in second['start']])
        third = scheduler.schedule(
            document, completed={'FIND-001:build', 'FIND-001:test'},
            gate_decisions=gates)
        self.assertNotIn('test', [job['kind'] for job in third['start']])

    def test_default_finding_and_agent_caps(self):
        document = make_state(*[f'FIND-{n:03d}' for n in range(1, 6)])
        result = scheduler.schedule(
            document, gate_decisions=allow_gates(*document['findings']))
        started = result['start']
        self.assertEqual(result['rotation'], 1)
        self.assertEqual({job['finding_id'] for job in started},
                         {'FIND-001', 'FIND-002', 'FIND-003'})
        self.assertLessEqual(len({job['finding_id'] for job in started}), 3)
        agents = ('static', 'test', 'judge')
        self.assertLessEqual(
            sum(job['kind'] in agents for job in started), 4)
        self.assertLessEqual(
            sum(job['kind'] == 'build' for job in started), 1)
        self.assertLessEqual(
            sum(job['kind'] == 'test' for job in started), 1)
        self.assertLessEqual(
            sum(job['kind'] == 'judge' for job in started), 2)

    def test_builds_are_capped_at_one_across_findings(self):
        document = make_state('FIND-001', 'FIND-002', 'FIND-003')
        for finding_id in document['findings']:
            state.checkpoint(document, finding_id, 'static', 'FAILED',
                             error='static source unavailable')
        result = scheduler.schedule(
            document, gate_decisions=allow_gates(*document['findings']))
        self.assertEqual(
            sum(job['kind'] == 'build' for job in result['start']), 1)
        self.assertNotIn('test', [job['kind'] for job in result['start']])

    def test_tests_are_capped_at_one_across_findings(self):
        document = make_state('FIND-001', 'FIND-002', 'FIND-003')
        for finding_id in document['findings']:
            state.complete_stage(document, finding_id, 'static',
                                 refs=[f'findings/{finding_id}/static.json'])
        result = scheduler.schedule(
            document,
            completed={f'{finding_id}:build'
                       for finding_id in document['findings']},
            gate_decisions=allow_gates(*document['findings']))
        self.assertEqual(
            sum(job['kind'] == 'test' for job in result['start']), 1)
        self.assertLessEqual(
            sum(job['kind'] in ('static', 'test', 'judge')
                for job in result['start']), 4)

    def test_judges_are_capped_at_two_and_can_be_lowered(self):
        document = make_state('FIND-001', 'FIND-002', 'FIND-003')
        for finding_id in document['findings']:
            complete_both_branches(document, finding_id)
        gates = allow_gates(*document['findings'])
        default = scheduler.schedule(document, gate_decisions=gates)
        judges = [job for job in default['start'] if job['kind'] == 'judge']
        self.assertEqual(len(judges), 2)
        lowered = scheduler.schedule(
            document, platform_limits={'max_parallel_judges': 1},
            gate_decisions=gates)
        self.assertEqual(
            sum(job['kind'] == 'judge' for job in lowered['start']), 1)
        zero = scheduler.schedule(
            document, platform_limits={'max_parallel_judges': 0},
            gate_decisions=gates)
        self.assertFalse(any(job['kind'] == 'judge'
                             for job in zero['start']))

    def test_agent_cap_can_be_lowered_or_zero(self):
        document = make_state('FIND-001')
        gates = allow_gates()
        lowered = scheduler.schedule(
            document, platform_limits={'max_agents': 1},
            gate_decisions=gates)
        self.assertLessEqual(
            sum(job['kind'] in ('static', 'test', 'judge')
                for job in lowered['start']), 1)
        zero = scheduler.schedule(
            document, limits={'max_agents': 0}, gate_decisions=gates)
        self.assertFalse(any(job['kind'] in ('static', 'test', 'judge')
                             for job in zero['start']))
        no_finding = scheduler.schedule(
            document, global_limits={'max_parallel_findings': 0},
            gate_decisions=gates)
        self.assertEqual(no_finding['start'], [])

    def test_limits_are_validated_even_when_nothing_can_start(self):
        document = make_state('FIND-001')
        with self.assertRaises(ValueError):
            scheduler.schedule(document,
                               platform_limits={'max_agents': True})
        with self.assertRaises(ValueError):
            scheduler.schedule(document,
                               global_limits={'max_parallel_tests': -1})
        with self.assertRaises(ValueError):
            scheduler.jobs_for_state(document, completed=[''])

    def test_running_jobs_consume_capacity_and_are_not_reselected(self):
        document = make_state('FIND-001', 'FIND-002')
        gates = allow_gates('FIND-001', 'FIND-002')
        running = scheduler.jobs_for_state(
            document, completed=(), gate_decisions=gates)[:1]
        self.assertEqual(running[0]['id'], 'FIND-001:static')
        result = scheduler.schedule(
            document, running=running, gate_decisions=gates,
            platform_limits={'max_agents': 1,
                             'max_parallel_findings': 1})
        self.assertNotIn(running[0]['id'],
                         [job['id'] for job in result['start']])
        # With the only agent slot and finding slot occupied, FIND-002 must
        # wait, while the independent non-agent build for FIND-001 may start.
        self.assertFalse(any(job['finding_id'] == 'FIND-002'
                             for job in result['start']))
        self.assertNotIn('static', [job['kind'] for job in result['start']])

    def test_running_jobs_must_be_valid_and_unique(self):
        document = make_state('FIND-001')
        job = scheduler.make_job('FIND-001', 'static')
        with self.assertRaises(ValueError):
            scheduler.schedule(document, running=[job, job])
        bad = copy.deepcopy(job)
        bad['kind'] = 'exploit'
        with self.assertRaises(ValueError):
            scheduler.schedule(document, running=[bad])
        with self.assertRaises(ValueError):
            scheduler.schedule(document, running=[job],
                               completed={job['id']})

    def test_completed_jobs_are_not_selected_again(self):
        document = make_state('FIND-001')
        completed = {'FIND-001:static', 'FIND-001:build'}
        gates = allow_gates()
        jobs = scheduler.jobs_for_state(
            document, completed=completed, gate_decisions=gates)
        self.assertNotIn('FIND-001:static', [job['id'] for job in jobs])
        self.assertNotIn('FIND-001:build', [job['id'] for job in jobs])
        self.assertIn('FIND-001:test', [job['id'] for job in jobs])
        self.assertNotIn('FIND-001:static',
                         [job['id'] for job in
                          scheduler.schedule(document,
                                             completed=completed,
                                             gate_decisions=gates)['start']])

    def test_dependencies_require_completion_not_selection(self):
        candidates = [
            scheduler.make_job('FIND-001', 'build'),
            scheduler.make_job('FIND-001', 'test'),
        ]
        result = scheduler.select_jobs(candidates)
        self.assertEqual([job['id'] for job in result['start']],
                         ['FIND-001:build'])
        result = scheduler.select_jobs(
            candidates, completed={'FIND-001:build'})
        self.assertEqual([job['id'] for job in result['start']],
                         ['FIND-001:test'])
        blocked = copy.deepcopy(candidates)
        blocked[0]['depends_on'] = ['FIND-001:missing']
        self.assertEqual(scheduler.select_jobs(blocked)['start'], [])

    def test_fair_round_robin_rotation_across_calls(self):
        candidates = [scheduler.make_job(f'FIND-{n:03d}', 'static')
                      for n in range(1, 5)]
        limits = {'max_parallel_findings': 2, 'max_agents': 2}
        first = scheduler.select_jobs(candidates, limits=limits)
        self.assertEqual([job['finding_id'] for job in first['start']],
                         ['FIND-001', 'FIND-002'])
        self.assertEqual(first['rotation'], 2)
        second = scheduler.select_jobs(
            candidates, rotation=first['rotation'], limits=limits)
        self.assertEqual([job['finding_id'] for job in second['start']],
                         ['FIND-003', 'FIND-004'])
        self.assertEqual(second['rotation'], 0)
        third = scheduler.select_jobs(
            candidates, rotation=second['rotation'], limits=limits)
        self.assertEqual([job['finding_id'] for job in third['start']],
                         ['FIND-001', 'FIND-002'])

    def test_fairness_takes_one_job_per_finding_per_round(self):
        candidates = [
            scheduler.make_job('FIND-001', 'static'),
            scheduler.make_job('FIND-001', 'build'),
            scheduler.make_job('FIND-002', 'static'),
            scheduler.make_job('FIND-002', 'build'),
        ]
        result = scheduler.select_jobs(candidates)
        ids = [job['id'] for job in result['start']]
        self.assertEqual(ids, ['FIND-001:static', 'FIND-002:static',
                               'FIND-001:build'])
        self.assertLess(ids.index('FIND-002:static'),
                        ids.index('FIND-001:build'))
        self.assertEqual(result['rotation'], 1)

    def test_no_capacity_leaves_rotation_unchanged(self):
        candidates = [scheduler.make_job('FIND-001', 'static')]
        result = scheduler.select_jobs(
            candidates, rotation=7, limits={'max_agents': 0})
        self.assertEqual(result['start'], [])
        self.assertEqual(result['rotation'], 7)
        with self.assertRaises(ValueError):
            scheduler.select_jobs(candidates, rotation=True)
        with self.assertRaises(ValueError):
            scheduler.select_jobs(candidates, rotation=-1)

    def test_returned_limits_are_effective_and_independent(self):
        candidates = [scheduler.make_job('FIND-001', 'static')]
        result = scheduler.select_jobs(
            candidates, platform_limits={'max_agents': 1})
        self.assertEqual(result['limits']['max_agents'], 1)
        self.assertEqual(result['limits']['max_parallel_judges'], 2)
        result['limits']['max_agents'] = 0
        self.assertEqual(
            scheduler.validate_limits()['max_agents'], 4)
        self.assertEqual(set(result), {'start', 'rotation', 'limits'})

    def test_make_job_rejects_invalid_inputs(self):
        with self.assertRaises(ValueError):
            scheduler.make_job('bad id', 'static')
        with self.assertRaises(ValueError):
            scheduler.make_job('FIND-001', 'judge ')
        with self.assertRaises(ValueError):
            scheduler.make_job('FIND-001', 'static',
                               depends_on=['FIND-001:static'])
        with self.assertRaises(ValueError):
            scheduler.make_job('FIND-001', 'static', depends_on='oops')


class DynamicGateTests(unittest.TestCase):
    def test_dynamic_running_state_schedules_one_phase_at_a_time(self):
        document = make_state('FIND-001')
        state.complete_stage(
            document, 'FIND-001', 'static',
            refs=['findings/FIND-001/static/result.json'])
        state.begin_stage(document, 'FIND-001', 'dynamic')
        gates = allow_gates()

        first = scheduler.schedule(document, gate_decisions=gates)
        self.assertEqual([job['id'] for job in first['start']],
                         ['FIND-001:build'])
        running_build = scheduler.make_job('FIND-001', 'build')
        self.assertEqual(
            scheduler.schedule(
                document, running=[running_build],
                gate_decisions=gates)['start'], [])

        second = scheduler.schedule(
            document, completed={'FIND-001:build'}, gate_decisions=gates)
        self.assertEqual([job['id'] for job in second['start']],
                         ['FIND-001:test'])
        running_test = scheduler.make_job('FIND-001', 'test')
        self.assertEqual(
            scheduler.schedule(
                document, running=[running_test],
                completed={'FIND-001:build'},
                gate_decisions=gates)['start'], [])
        self.assertEqual(
            scheduler.jobs_for_state(
                document, running=[running_test],
                completed={'FIND-001:build'},
                gate_decisions=gates), [])
        self.assertEqual(
            scheduler.schedule(
                document,
                completed={'FIND-001:build', 'FIND-001:test'},
                gate_decisions=gates)['start'], [])

    def test_missing_or_non_allow_gate_withholds_build_and_test(self):
        document = make_state('FIND-001')
        denied = [
            ('NEED_AUTHORIZATION', policy.NEED_AUTHORIZATION,
             'HOST_AUTHORIZATION_REQUIRED'),
            ('BLOCKED', policy.BLOCKED, 'ISOLATION_UNVERIFIED'),
            ('NO_TEST_AVAILABLE', policy.NO_TEST_AVAILABLE,
             'NO_TEST_ENTRY'),
        ]
        cases = [None, {}]
        cases.extend({
            'FIND-001': {'decision': decision, 'reason': reason},
        } for _, decision, reason in denied)
        for gates in cases:
            with self.subTest(gates=gates):
                jobs = scheduler.jobs_for_state(
                    document, gate_decisions=gates)
                self.assertEqual(
                    [job['id'] for job in jobs], ['FIND-001:static'])
                result = scheduler.schedule(
                    document, gate_decisions=gates)
                self.assertEqual(
                    [job['id'] for job in result['start']],
                    ['FIND-001:static'])
                # A completed build alone never bypasses the gate for test.
                self.assertEqual(
                    [job['id'] for job in scheduler.jobs_for_state(
                        document, completed={'FIND-001:build'},
                        gate_decisions=gates)],
                    ['FIND-001:static'])

    def test_valid_allow_gate_enables_build_then_test(self):
        document = make_state('FIND-001')
        gates = allow_gates(reason='EXISTING_ISOLATION_VERIFIED')
        jobs = scheduler.jobs_for_state(document, gate_decisions=gates)
        self.assertEqual(
            [job['id'] for job in jobs],
            ['FIND-001:static', 'FIND-001:build', 'FIND-001:test'])
        first = scheduler.schedule(document, gate_decisions=gates)
        first_ids = [job['id'] for job in first['start']]
        self.assertIn('FIND-001:build', first_ids)
        self.assertNotIn('FIND-001:test', first_ids)
        second = scheduler.schedule(
            document, completed={'FIND-001:build'}, gate_decisions=gates)
        second_ids = [job['id'] for job in second['start']]
        self.assertIn('FIND-001:test', second_ids)
        self.assertNotIn('FIND-001:build', second_ids)

    def test_malformed_gate_records_raise(self):
        document = make_state('FIND-001')
        bad_values = [
            [],
            'ALLOW',
            True,
            {'FIND-001': 'ALLOW'},
            {'FIND-001': True},
            {'FIND-001': None},
            {'FIND-001': {}},
            {'FIND-001': {'decision': policy.ALLOW}},
            {'FIND-001': {'reason': 'USER_SPECIFIED_ISOLATED'}},
            {'FIND-001': {'decision': policy.ALLOW,
                          'reason': 'USER_SPECIFIED_ISOLATED',
                          'extra': True}},
            {'FIND-001': {'decision': 'allow', 'reason': 'reason'}},
            {'FIND-001': {'decision': policy.ALLOW, 'reason': '   '}},
            {'FIND-001': {'decision': policy.ALLOW, 'reason': 3}},
            {'FIND-999': {'decision': policy.ALLOW,
                          'reason': 'USER_SPECIFIED_ISOLATED'}},
            {'bad id': {'decision': policy.ALLOW,
                        'reason': 'USER_SPECIFIED_ISOLATED'}},
        ]
        for gates in bad_values:
            with self.subTest(gates=gates):
                with self.assertRaises(ValueError):
                    scheduler.jobs_for_state(
                        document, gate_decisions=gates)
        with self.assertRaises(ValueError):
            scheduler.schedule(document, gate_decisions='ALLOW')

    def test_alias_job_ids_are_rejected_in_running_completed_and_candidates(self):
        document = make_state('FIND-001')
        gates = allow_gates()
        canonical = scheduler.jobs_for_state(
            document, gate_decisions=gates)
        self.assertEqual(len(canonical), len({job['id'] for job in canonical}))
        self.assertEqual(
            scheduler.jobs_for_state(document, gate_decisions=gates),
            canonical)
        alias = copy.deepcopy(canonical[0])
        alias['id'] = 'FIND-001:static-alias'
        with self.assertRaises(ValueError):
            scheduler.schedule(
                document, running=[alias], gate_decisions=gates)
        with self.assertRaises(ValueError):
            scheduler.jobs_for_state(
                document, running=[alias], gate_decisions=gates)
        with self.assertRaises(ValueError):
            scheduler.select_jobs([alias])
        for completed in ('FIND-001', 'FIND-001:alias',
                          'FIND-001:build:extra', 'FIND-001:BUILD'):
            with self.subTest(completed=completed):
                with self.assertRaises(ValueError):
                    scheduler.jobs_for_state(
                        document, completed={completed},
                        gate_decisions=gates)
                with self.assertRaises(ValueError):
                    scheduler.schedule(
                        document, completed={completed},
                        gate_decisions=gates)


class BlockedAndLimitationTests(unittest.TestCase):
    def test_blocked_branch_awaits_user_and_does_not_schedule_judge(self):
        document = make_state('FIND-001')
        state.checkpoint(document, 'FIND-001', 'static', 'BLOCKED',
                         error='environment isolation not verified')
        state.complete_stage(document, 'FIND-001', 'dynamic',
                             refs=['findings/FIND-001/dynamic/result.json'])
        # state.ready_actions calls BLOCKED with a recorded reason a resolved
        # limitation, but the scheduler keeps the finding awaiting the user.
        self.assertIn(('FIND-001', 'judge'),
                      state.ready_actions(document))
        kinds = [job['kind'] for job in scheduler.jobs_for_state(
            document, gate_decisions=allow_gates())]
        self.assertNotIn('judge', kinds)
        self.assertEqual(
            scheduler.next_action('BLOCKED', 'COMPLETED', True, 1),
            'BLOCKED')

    def test_failed_and_skipped_limitations_allow_judge(self):
        for terminal in ('FAILED', 'SKIPPED'):
            with self.subTest(terminal=terminal):
                document = make_state('FIND-001')
                state.checkpoint(document, 'FIND-001', 'static', terminal,
                                 error='source unavailable; limitation recorded')
                state.complete_stage(
                    document, 'FIND-001', 'dynamic',
                    refs=['findings/FIND-001/dynamic/result.json'])
                self.assertIn(
                    'judge',
                    [job['kind'] for job in
                     scheduler.jobs_for_state(
                         document, gate_decisions=allow_gates())])
                self.assertEqual(
                    scheduler.next_action(terminal, 'COMPLETED', True, 1),
                    'INCONCLUSIVE')

    def test_one_blocked_or_failed_finding_does_not_block_others(self):
        document = make_state('FIND-001', 'FIND-002', 'FIND-003')
        state.checkpoint(document, 'FIND-001', 'static', 'BLOCKED',
                         error='awaiting authorization')
        state.checkpoint(document, 'FIND-002', 'static', 'FAILED',
                         error='compiler unavailable')
        gates = allow_gates(*document['findings'])
        result = scheduler.schedule(document, gate_decisions=gates)
        started_findings = {job['finding_id'] for job in result['start']}
        self.assertIn('FIND-003', started_findings)
        # FIND-003 is untouched by the blocked and failed findings.
        self.assertIn(
            'FIND-003:static',
            [job['id'] for job in result['start']])
        # FIND-002's failed static branch does not remove its independent
        # dynamic work from the candidate set.
        self.assertIn(
            'FIND-002:build',
            [job['id'] for job in scheduler.jobs_for_state(
                document, gate_decisions=gates)])


class SingleAgentPlanTests(unittest.TestCase):
    def test_single_agent_plan_is_sequential_and_declares_weaker_isolation(self):
        plan = scheduler.single_agent_plan(['FIND-001', 'FIND-002'])
        self.assertEqual(plan['mode'], 'SINGLE_AGENT')
        self.assertIs(plan['independent_review'], False)
        self.assertIs(plan['independent_review_available'], False)
        self.assertIs(plan['dynamic_gate_required'], True)
        self.assertEqual(plan['context_isolation'],
                         scheduler.SINGLE_AGENT_CONTEXT_ISOLATION)
        self.assertEqual(plan['warning'], scheduler.SINGLE_AGENT_WARNING)
        self.assertIn('isolation', plan['warning'].lower())
        self.assertIn('independent review', plan['warning'].lower())
        steps = plan['steps']
        self.assertEqual(len(steps), 8)
        self.assertEqual([step['order'] for step in steps],
                         list(range(1, 9)))
        self.assertEqual([(step['finding_id'], step['stage'])
                          for step in steps], [
            ('FIND-001', 'static'),
            ('FIND-001', 'dynamic'),
            ('FIND-001', 'judge'),
            ('FIND-001', 'report'),
            ('FIND-002', 'static'),
            ('FIND-002', 'dynamic'),
            ('FIND-002', 'judge'),
            ('FIND-002', 'report'),
        ])

    def test_steps_read_and_write_only_their_stage_files(self):
        steps = scheduler.single_agent_plan('FIND-001')['steps']
        by_stage = {step['stage']: step for step in steps}
        self.assertEqual(by_stage['static']['writes'],
                         ['findings/FIND-001/static/result.json'])
        self.assertEqual(by_stage['dynamic']['writes'],
                         ['findings/FIND-001/dynamic/result.json'])
        self.assertEqual(by_stage['judge']['writes'],
                         ['findings/FIND-001/verdict.json'])
        self.assertEqual(by_stage['report']['writes'],
                         ['findings/FIND-001/report.md'])
        self.assertNotIn('findings/FIND-001/dynamic/result.json',
                         by_stage['static']['reads'])
        self.assertNotIn('findings/FIND-001/static/result.json',
                         by_stage['dynamic']['reads'])
        self.assertIn('findings/FIND-001/finding.json',
                      by_stage['static']['reads'])
        self.assertIn('environment.json', by_stage['dynamic']['reads'])
        self.assertIn('findings/FIND-001/static/result.json',
                      by_stage['judge']['reads'])
        self.assertIn('findings/FIND-001/dynamic/result.json',
                      by_stage['judge']['reads'])
        self.assertIn('findings/FIND-001/verdict.json',
                      by_stage['report']['reads'])
        for stage, step in by_stage.items():
            self.assertEqual(step['job_id'], f'FIND-001:{stage}'
                             if stage in ('static', 'judge', 'report')
                             else 'FIND-001:test')
            self.assertIsInstance(step['reads'], list)
            self.assertIsInstance(step['writes'], list)

    def test_single_agent_plan_validation_and_input_immutability(self):
        ids = ['FIND-002', 'FIND-001']
        original = list(ids)
        plan = scheduler.single_agent_plan(ids)
        self.assertEqual(ids, original)
        self.assertEqual([step['finding_id'] for step in plan['steps']
                          if step['stage'] == 'static'],
                         ['FIND-002', 'FIND-001'])
        with self.assertRaises(ValueError):
            scheduler.single_agent_plan(['FIND-001', 'FIND-001'])
        with self.assertRaises(ValueError):
            scheduler.single_agent_plan(['bad id'])
        with self.assertRaises(ValueError):
            scheduler.single_agent_plan([])
        with self.assertRaises(ValueError):
            scheduler.single_agent_plan('FIND-001', stages=('static', 'x'))
        with self.assertRaises(ValueError):
            scheduler.single_agent_plan('FIND-001', stages=())


class RetryLedgerTests(unittest.TestCase):
    RETRY_KINDS = ('parse', 'agent', 'schema', 'build', 'execution')

    def test_default_retry_limits_follow_policy(self):
        for kind in self.RETRY_KINDS:
            self.assertEqual(policy.retry_limit(kind),
                             scheduler.retry_limit(kind))
        expected = {'parse': 2, 'agent': 2, 'schema': 2, 'build': 2,
                    'execution': 1, 'judge': 2}
        for kind, limit in expected.items():
            self.assertEqual(scheduler.retry_limit(kind), limit)

    def test_retry_sequences_use_numeric_limits(self):
        expected = {'parse': 2, 'agent': 2, 'schema': 2, 'build': 2,
                    'execution': 1}
        for kind, limit in expected.items():
            with self.subTest(kind=kind):
                ledger = scheduler.new_retry_ledger()
                results = []
                for number in range(limit + 1):
                    ledger, allowed = scheduler.record_attempt(
                        ledger, kind, f'unique error {number}')
                    results.append(allowed)
                self.assertEqual(results, [True] * limit + [False])
                self.assertEqual(
                    ledger['kinds'][kind]['attempts'], limit + 1)
                self.assertFalse(scheduler.retry_allowed(
                    ledger, kind, 'another unique error',
                    new_evidence=True))

    def test_judge_rounds_are_limited_to_two_total(self):
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(
            ledger, 'judge', 'review reason one')
        self.assertTrue(allowed)
        self.assertEqual(ledger['kinds']['judge']['attempts'], 1)
        ledger, allowed = scheduler.record_attempt(
            ledger, 'judge', 'review reason two')
        self.assertFalse(allowed)
        self.assertEqual(ledger['kinds']['judge']['attempts'], 2)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'judge', 'review reason three', new_evidence=True))

    def test_same_error_twice_stops_without_new_evidence(self):
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(ledger, 'build', 'boom')
        self.assertTrue(allowed)
        ledger, allowed = scheduler.record_attempt(
            ledger, 'build', '  boom  ')
        self.assertFalse(allowed)
        self.assertFalse(scheduler.retry_allowed(ledger, 'build', 'boom'))
        self.assertTrue(scheduler.retry_allowed(
            ledger, 'build', 'boom', new_evidence=True))
        self.assertEqual(ledger['kinds']['build']['attempts'], 2)
        # New evidence never raises the numeric ceiling.
        ledger, allowed = scheduler.record_attempt(
            ledger, 'build', 'boom', new_evidence=True)
        self.assertFalse(allowed)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'build', 'boom', new_evidence=True))

    def test_different_errors_continue_until_the_numeric_limit(self):
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(ledger, 'execution', 'a')
        self.assertTrue(allowed)
        ledger, allowed = scheduler.record_attempt(ledger, 'execution', 'b')
        self.assertFalse(allowed)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'execution', 'c', new_evidence=True))

    def test_judge_same_unresolved_reason_stops_before_second_round(self):
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(
            ledger, 'judge', 'ambiguous evidence relation')
        self.assertTrue(allowed)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'judge', 'ambiguous evidence relation'))
        self.assertTrue(scheduler.retry_allowed(
            ledger, 'judge', 'ambiguous evidence relation',
            new_evidence=True))
        self.assertTrue(scheduler.retry_allowed(
            ledger, 'judge', 'different review reason'))

    def test_ledger_is_immutable_json_safe_and_fresh(self):
        ledger = scheduler.new_retry_ledger()
        original = copy.deepcopy(ledger)
        updated, allowed = scheduler.record_attempt(
            ledger, 'parse', 'bad json')
        self.assertTrue(allowed)
        self.assertEqual(ledger, original)
        self.assertIsNot(updated, ledger)
        json.dumps(updated, allow_nan=False)
        second = scheduler.new_retry_ledger()
        second['kinds']['parse']['attempts'] = 99
        self.assertEqual(
            scheduler.new_retry_ledger()['kinds']['parse']['attempts'], 0)
        scheduler.retry_allowed(updated, 'parse', 'bad json')
        self.assertEqual(updated['kinds']['parse']['attempts'], 1)

    def test_success_clears_consecutive_error_slots_without_resetting_budget(self):
        config = policy.load_config()
        config['retries']['build'] = 5
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(
            ledger, 'build', 'A', config=config)
        self.assertTrue(allowed)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'build', 'A', config=config))
        snapshot = copy.deepcopy(ledger)
        after_success = scheduler.record_success(ledger, 'build')
        self.assertEqual(ledger, snapshot)
        self.assertIsNot(after_success, ledger)
        self.assertEqual(after_success['kinds']['build']['attempts'], 1)
        self.assertIsNone(after_success['kinds']['build']['last_error'])
        self.assertIsNone(after_success['kinds']['build']['previous_error'])
        json.dumps(after_success, allow_nan=False)
        self.assertTrue(scheduler.retry_allowed(
            after_success, 'build', 'A', config=config))
        after_success, allowed = scheduler.record_attempt(
            after_success, 'build', 'A', config=config)
        self.assertTrue(allowed)
        self.assertEqual(after_success['kinds']['build']['attempts'], 2)
        after_success, allowed = scheduler.record_attempt(
            after_success, 'build', 'A', config=config)
        self.assertFalse(allowed)
        self.assertEqual(after_success['kinds']['build']['attempts'], 3)

    def test_success_never_raises_the_numeric_retry_limit(self):
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(ledger, 'build', 'A')
        self.assertTrue(allowed)
        ledger = scheduler.record_success(ledger, 'build')
        self.assertTrue(scheduler.retry_allowed(ledger, 'build', 'A'))
        ledger, allowed = scheduler.record_attempt(ledger, 'build', 'A')
        self.assertTrue(allowed)
        self.assertEqual(ledger['kinds']['build']['attempts'], 2)
        ledger, allowed = scheduler.record_attempt(ledger, 'build', 'B')
        self.assertFalse(allowed)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'build', 'C', new_evidence=True))
        ledger = scheduler.record_success(ledger, 'build')
        self.assertEqual(ledger['kinds']['build']['attempts'], 3)
        self.assertFalse(scheduler.retry_allowed(
            ledger, 'build', 'C', new_evidence=True))
        judge = scheduler.new_retry_ledger()
        judge, _ = scheduler.record_attempt(judge, 'judge', 'A')
        judge, _ = scheduler.record_attempt(judge, 'judge', 'B')
        judge = scheduler.record_success(judge, 'judge')
        self.assertEqual(judge['kinds']['judge']['attempts'], 2)
        self.assertFalse(scheduler.retry_allowed(
            judge, 'judge', 'C', new_evidence=True))

    def test_success_validates_kind_and_ledger_like_other_ledger_helpers(self):
        ledger = scheduler.new_retry_ledger()
        with self.assertRaises(ValueError):
            scheduler.record_success(ledger, 'unknown')
        with self.assertRaises(ValueError):
            scheduler.record_success({'version': 2, 'kinds': ledger['kinds']},
                                     'build')

    def test_invalid_ledgers_errors_kinds_and_config(self):
        ledger = scheduler.new_retry_ledger()
        for bad in (None, [], {}, {'version': 2, 'kinds': ledger['kinds']},
                    {'version': 1, 'kinds': {}},
                    {'version': 1, 'kinds': ledger['kinds'], 'extra': 1}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    scheduler.retry_allowed(bad, 'build', 'x')
        broken = copy.deepcopy(ledger)
        broken['kinds']['build']['attempts'] = True
        with self.assertRaises(ValueError):
            scheduler.retry_allowed(broken, 'build', 'x')
        broken = copy.deepcopy(ledger)
        broken['kinds']['build']['attempts'] = -1
        with self.assertRaises(ValueError):
            scheduler.retry_allowed(broken, 'build', 'x')
        broken = copy.deepcopy(ledger)
        broken['kinds']['build']['last_error'] = 3
        with self.assertRaises(ValueError):
            scheduler.retry_allowed(broken, 'build', 'x')
        with self.assertRaises(ValueError):
            scheduler.retry_allowed(ledger, 'unknown', 'x')
        with self.assertRaises(ValueError):
            scheduler.retry_allowed(ledger, 'build', 3)
        with self.assertRaises(ValueError):
            scheduler.record_attempt(ledger, 'unknown', 'x')
        with self.assertRaises(ValueError):
            scheduler.record_attempt(ledger, 'build', 'x',
                                     new_evidence=1)

    def test_config_lowers_retry_limits(self):
        config = policy.load_config()
        config['retries']['execution'] = 0
        config['retries']['judge_rounds'] = 1
        ledger = scheduler.new_retry_ledger()
        ledger, allowed = scheduler.record_attempt(
            ledger, 'execution', 'failed', config=config)
        self.assertFalse(allowed)
        ledger, allowed = scheduler.record_attempt(
            ledger, 'judge', 'unresolved', config=config)
        self.assertFalse(allowed)
        with self.assertRaises(ValueError):
            scheduler.record_attempt(ledger, 'build', 'x',
                                     config={'retries': {}})


if __name__ == '__main__':
    unittest.main()

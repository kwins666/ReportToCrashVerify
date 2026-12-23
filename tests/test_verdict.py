"""Tests for conservative verdicts and bounded independent review routing."""

import inspect
import json
import types
import unittest

import observations
from observations import assess
import verdict as verdict_module
from verdict import (
    REVIEW_REASONS,
    decide,
    decide_assessment,
    resolve,
    resolve_assessment,
)


STATIC_VERDICTS = (
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
)

# Dynamic verdicts are derived from observations, their single source of truth.
DYNAMIC_VERDICTS = tuple(sorted(observations.DYNAMIC_VERDICTS))

FINAL_VERDICTS = frozenset(STATIC_VERDICTS)
RESULT_VERDICTS = FINAL_VERDICTS | {'REVIEW'}
ALL_BASES = frozenset({'STATIC_ONLY', 'DYNAMIC_ONLY', 'BOTH', 'NONE'})
STRUCTURED_RESULT_KEYS = frozenset({
    'verdict',
    'basis',
    'review_required',
    'review_reasons',
    'missing_info',
})

# Explicit expected 40-row design section 5 matrix, including its internal
# review action.  This is intentionally not computed from the matrix rules.
EXPECTED_DECISIONS = {
    ('CONFIRMED', 'REPRODUCED'): ('CONFIRMED', 'BOTH'),
    ('CONFIRMED', 'NOT_REPRODUCED'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'NOT_COVERED'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'COVERAGE_UNKNOWN'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'BUILD_FAILED'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'EXECUTION_FAILED'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'NO_TEST_AVAILABLE'): ('CONFIRMED', 'STATIC_ONLY'),
    ('CONFIRMED', 'INCONCLUSIVE'): ('CONFIRMED', 'STATIC_ONLY'),
    ('LIKELY_TRUE', 'REPRODUCED'): ('CONFIRMED', 'DYNAMIC_ONLY'),
    ('LIKELY_TRUE', 'NOT_REPRODUCED'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'NOT_COVERED'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'COVERAGE_UNKNOWN'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'BUILD_FAILED'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'EXECUTION_FAILED'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'NO_TEST_AVAILABLE'): ('LIKELY_TRUE', 'NONE'),
    ('LIKELY_TRUE', 'INCONCLUSIVE'): ('LIKELY_TRUE', 'NONE'),
    ('INCONCLUSIVE', 'REPRODUCED'): ('CONFIRMED', 'DYNAMIC_ONLY'),
    ('INCONCLUSIVE', 'NOT_REPRODUCED'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'NOT_COVERED'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'COVERAGE_UNKNOWN'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'BUILD_FAILED'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'EXECUTION_FAILED'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'NO_TEST_AVAILABLE'): ('INCONCLUSIVE', 'NONE'),
    ('INCONCLUSIVE', 'INCONCLUSIVE'): ('INCONCLUSIVE', 'NONE'),
    ('LIKELY_FALSE', 'REPRODUCED'): ('REVIEW', 'NONE'),
    ('LIKELY_FALSE', 'NOT_REPRODUCED'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'NOT_COVERED'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'COVERAGE_UNKNOWN'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'BUILD_FAILED'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'EXECUTION_FAILED'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'NO_TEST_AVAILABLE'): ('LIKELY_FALSE', 'NONE'),
    ('LIKELY_FALSE', 'INCONCLUSIVE'): ('LIKELY_FALSE', 'NONE'),
    ('FALSE_POSITIVE', 'REPRODUCED'): ('REVIEW', 'NONE'),
    ('FALSE_POSITIVE', 'NOT_REPRODUCED'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'NOT_COVERED'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'COVERAGE_UNKNOWN'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'BUILD_FAILED'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'EXECUTION_FAILED'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'NO_TEST_AVAILABLE'): ('FALSE_POSITIVE', 'NONE'),
    ('FALSE_POSITIVE', 'INCONCLUSIVE'): ('FALSE_POSITIVE', 'NONE'),
}

# One assessment for every dynamic verdict plus a conflicted assessment.
ASSESSMENTS = (
    assess('COMPLETED', True, True),      # REPRODUCED
    assess('COMPLETED', True, False),     # NOT_REPRODUCED
    assess('COMPLETED', False, False),    # NOT_COVERED
    assess('COMPLETED', None, False),     # COVERAGE_UNKNOWN
    assess('BUILD_FAILED', None, None),   # BUILD_FAILED
    assess('EXECUTION_FAILED', None, None),
    assess('NO_TEST_AVAILABLE', None, None),
    assess('COMPLETED', None, None),      # INCONCLUSIVE
    assess('COMPLETED', False, True),     # INCONCLUSIVE, evidence conflict
)

CONFLICT_ASSESSMENT = assess('COMPLETED', False, True)
NON_CONFLICT_ASSESSMENT = assess('COMPLETED', True, True)


def assert_valid_result(test, result):
    test.assertIsInstance(result, tuple)
    test.assertEqual(len(result), 2)
    verdict, basis = result
    test.assertIsInstance(verdict, str)
    test.assertIsInstance(basis, str)
    test.assertIn(verdict, RESULT_VERDICTS)
    test.assertIn(basis, ALL_BASES)
    if verdict == 'CONFIRMED':
        test.assertIn(basis, ('STATIC_ONLY', 'DYNAMIC_ONLY', 'BOTH'))
    else:
        test.assertEqual(basis, 'NONE')


class DecideTests(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(decide('FALSE_POSITIVE', 'REPRODUCED'),
                         ('REVIEW', 'NONE'))
        self.assertEqual(decide('LIKELY_TRUE', 'NOT_REPRODUCED'),
                         ('LIKELY_TRUE', 'NONE'))
        self.assertEqual(decide('CONFIRMED', 'REPRODUCED'),
                         ('CONFIRMED', 'BOTH'))

    def test_verdict_tables_come_from_the_single_sources(self):
        self.assertEqual(verdict_module.STATIC_VERDICTS,
                         frozenset(STATIC_VERDICTS))
        self.assertEqual(frozenset(DYNAMIC_VERDICTS), {
            'REPRODUCED',
            'NOT_REPRODUCED',
            'NOT_COVERED',
            'COVERAGE_UNKNOWN',
            'BUILD_FAILED',
            'EXECUTION_FAILED',
            'NO_TEST_AVAILABLE',
            'INCONCLUSIVE',
        })
        self.assertIs(verdict_module.DYNAMIC_VERDICTS,
                      observations.DYNAMIC_VERDICTS)

    def test_full_static_by_dynamic_matrix(self):
        self.assertEqual(len(EXPECTED_DECISIONS), 40)
        self.assertEqual(
            set(EXPECTED_DECISIONS),
            {(static, dynamic) for static in STATIC_VERDICTS
             for dynamic in DYNAMIC_VERDICTS})
        for (static, dynamic), expected in EXPECTED_DECISIONS.items():
            with self.subTest(static=static, dynamic=dynamic):
                result = decide(static, dynamic)
                self.assertEqual(result, expected)
                assert_valid_result(self, result)

    def test_basis_is_only_used_for_confirmed_and_review_is_an_action(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                with self.subTest(static=static, dynamic=dynamic):
                    result = decide(static, dynamic)
                    assert_valid_result(self, result)
                    self.assertNotEqual(result, ('CONFIRMED', 'NONE'))
                    if result[0] != 'CONFIRMED':
                        self.assertEqual(result[1], 'NONE')

    def test_confirmed_static_keeps_static_only_for_every_non_reproduction(
            self):
        for dynamic in DYNAMIC_VERDICTS:
            with self.subTest(dynamic=dynamic):
                if dynamic == 'REPRODUCED':
                    expected = ('CONFIRMED', 'BOTH')
                else:
                    expected = ('CONFIRMED', 'STATIC_ONLY')
                self.assertEqual(decide('CONFIRMED', dynamic), expected)

    def test_rejects_unknown_or_wrongly_typed_static_verdicts(self):
        invalid = ('', 'confirmed', 'CONFIRMED ', ' UNKNOWN', 'REVIEW', 'NONE',
                   None, 0, 1, True, False, [], ['CONFIRMED'], {},
                   {'CONFIRMED'}, object())
        for static in invalid:
            for dynamic in ('REPRODUCED', 'NOT_REPRODUCED', 'BUILD_FAILED',
                            'INCONCLUSIVE'):
                with self.subTest(static=static, dynamic=dynamic):
                    with self.assertRaises(ValueError):
                        decide(static, dynamic)

    def test_rejects_unknown_or_wrongly_typed_dynamic_verdicts(self):
        invalid = ('', 'reproduced', 'REPRODUCED ', ' UNKNOWN', 'REVIEW',
                   'CONFIRMED', 'NONE', None, 0, 1, True, False, [],
                   ['REPRODUCED'], {}, {'REPRODUCED'}, object())
        for static in STATIC_VERDICTS:
            for dynamic in invalid:
                with self.subTest(static=static, dynamic=dynamic):
                    with self.assertRaises(ValueError):
                        decide(static, dynamic)

    def test_evidence_conflict_always_routes_to_review(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                with self.subTest(static=static, dynamic=dynamic):
                    self.assertEqual(
                        decide(static, dynamic, evidence_conflict=True),
                        ('REVIEW', 'NONE'))

    def test_default_and_explicit_false_conflict_are_the_same_decision(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                with self.subTest(static=static, dynamic=dynamic):
                    self.assertEqual(
                        decide(static, dynamic, evidence_conflict=False),
                        decide(static, dynamic))

    def test_evidence_conflict_must_be_keyword_only_and_exact_bool(self):
        with self.assertRaises(TypeError):
            decide('CONFIRMED', 'REPRODUCED', True)
        for flag in (0, 1, None, 'True', 'true', '', [], {}, object()):
            with self.subTest(evidence_conflict=flag):
                with self.assertRaises(ValueError):
                    decide('CONFIRMED', 'REPRODUCED',
                           evidence_conflict=flag)
        # The flag is validated even when the underlying matrix would not
        # call for review on its own.
        for flag in ('yes', 1, None):
            with self.subTest(evidence_conflict=flag, static='LIKELY_TRUE'):
                with self.assertRaises(ValueError):
                    decide('LIKELY_TRUE', 'NOT_REPRODUCED',
                           evidence_conflict=flag)

    def test_observations_assess_conflict_routes_to_review_for_every_static(
            self):
        assessment = assess('COMPLETED', False, True)
        self.assertEqual(assessment, {
            'verdict': 'INCONCLUSIVE', 'evidence_conflict': True})
        for static in STATIC_VERDICTS:
            with self.subTest(static=static):
                self.assertEqual(
                    decide(static, assessment['verdict'],
                           evidence_conflict=assessment['evidence_conflict']),
                    ('REVIEW', 'NONE'))

    def test_observations_assess_without_conflict_uses_normal_matrix(self):
        assessment = assess('COMPLETED', True, True)
        self.assertEqual(assessment, {
            'verdict': 'REPRODUCED', 'evidence_conflict': False})
        self.assertEqual(
            decide('CONFIRMED', assessment['verdict'],
                   evidence_conflict=assessment['evidence_conflict']),
            ('CONFIRMED', 'BOTH'))


class ReviewReasonTests(unittest.TestCase):
    def test_allowed_review_reasons_are_the_explicit_reviewed_codes(self):
        self.assertEqual(set(REVIEW_REASONS), {
            'INVALID_EVIDENCE_REFERENCE',
            'VERSION_MISMATCH',
            'MISSING_COUNTER_EVIDENCE_REVIEW',
            'EVIDENCE_CONFLICT',
            'QUALITY_EVIDENCE_MISSING',
            'QUALITY_REVIEW_REQUIRED',
        })

    def test_each_reason_forces_review_for_every_matrix_cell(self):
        for reason in REVIEW_REASONS:
            for static in STATIC_VERDICTS:
                for dynamic in DYNAMIC_VERDICTS:
                    with self.subTest(reason=reason, static=static,
                                      dynamic=dynamic):
                        self.assertEqual(
                            decide(static, dynamic,
                                   review_reasons=(reason,)),
                            ('REVIEW', 'NONE'))

    def test_review_reasons_accept_various_iterables_and_combinations(self):
        reasons = ('INVALID_EVIDENCE_REFERENCE', 'VERSION_MISMATCH')
        for supplied in (reasons, list(reasons), set(reasons),
                         frozenset(reasons), (part for part in reasons)):
            with self.subTest(supplied=supplied):
                self.assertEqual(
                    decide('CONFIRMED', 'REPRODUCED',
                           review_reasons=supplied),
                    ('REVIEW', 'NONE'))

    def test_empty_review_reasons_do_not_change_the_decision(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                expected = decide(static, dynamic)
                for reasons in ((), [], set(), frozenset()):
                    with self.subTest(static=static, dynamic=dynamic,
                                      review_reasons=reasons):
                        self.assertEqual(
                            decide(static, dynamic, review_reasons=reasons),
                            expected)

    def test_rejects_unknown_non_string_non_iterable_and_duplicate_reasons(
            self):
        invalid = (
            ('UNKNOWN',),
            ('version_mismatch',),
            ('VERSION_MISMATCH ',),
            (' VERSION_MISMATCH',),
            ('',),
            ('VERSION_MISMATCH', 7),
            ('VERSION_MISMATCH', None),
            ('VERSION_MISMATCH', 'VERSION_MISMATCH'),
            ('INVALID_EVIDENCE_REFERENCE', 'INVALID_EVIDENCE_REFERENCE'),
            ('EVIDENCE_CONFLICT', 'EVIDENCE_CONFLICT'),
            'VERSION_MISMATCH',   # a bare string is not a reason iterable
            b'VERSION_MISMATCH',
            None, 0, 1, True, False, object(),
        )
        for reasons in invalid:
            with self.subTest(review_reasons=reasons):
                with self.assertRaises(ValueError):
                    decide('CONFIRMED', 'REPRODUCED',
                           review_reasons=reasons)
        # Reasons are validated even when a binary flag or the matrix would
        # already call for review, and when the matrix would not.
        for static, dynamic, flag in (
                ('CONFIRMED', 'REPRODUCED', True),
                ('FALSE_POSITIVE', 'REPRODUCED', False),
                ('LIKELY_TRUE', 'NOT_REPRODUCED', False)):
            with self.subTest(static=static, dynamic=dynamic, flag=flag):
                with self.assertRaises(ValueError):
                    decide(static, dynamic, evidence_conflict=flag,
                           review_reasons=('UNKNOWN',))

    def test_review_reasons_are_keyword_only(self):
        with self.assertRaises(TypeError):
            decide('CONFIRMED', 'REPRODUCED', False,
                   ('VERSION_MISMATCH',))
        with self.assertRaises(TypeError):
            decide('CONFIRMED', 'REPRODUCED', False, ('VERSION_MISMATCH',))


class DecideAssessmentTests(unittest.TestCase):
    def test_adapter_matches_explicit_decide_for_all_static_and_assessments(
            self):
        for static in STATIC_VERDICTS:
            for assessment in ASSESSMENTS:
                with self.subTest(static=static, assessment=assessment):
                    expected = decide(
                        static, assessment['verdict'],
                        evidence_conflict=assessment['evidence_conflict'])
                    self.assertEqual(
                        decide_assessment(static, assessment), expected)
                    if assessment['evidence_conflict']:
                        self.assertEqual(
                            decide_assessment(static, assessment),
                            ('REVIEW', 'NONE'))
                    else:
                        self.assertEqual(
                            decide_assessment(static, assessment),
                            EXPECTED_DECISIONS[
                                (static, assessment['verdict'])])

    def test_conflict_and_non_conflict_assessments_for_every_static(self):
        self.assertEqual(CONFLICT_ASSESSMENT,
                         {'verdict': 'INCONCLUSIVE',
                          'evidence_conflict': True})
        self.assertEqual(NON_CONFLICT_ASSESSMENT,
                         {'verdict': 'REPRODUCED',
                          'evidence_conflict': False})
        for static in STATIC_VERDICTS:
            with self.subTest(static=static, conflict=True):
                self.assertEqual(
                    decide_assessment(static, CONFLICT_ASSESSMENT),
                    ('REVIEW', 'NONE'))
            with self.subTest(static=static, conflict=False):
                self.assertEqual(
                    decide_assessment(static, NON_CONFLICT_ASSESSMENT),
                    EXPECTED_DECISIONS[(static, 'REPRODUCED')])

    def test_requires_explicit_verdict_and_evidence_conflict_fields(self):
        for assessment in (
                {},
                {'verdict': 'INCONCLUSIVE'},
                {'verdict': 'REPRODUCED'},
                {'evidence_conflict': True},
                {'evidence_conflict': False},
                {'verdict': 'REPRODUCED', 'conflict': True},
        ):
            with self.subTest(assessment=assessment):
                with self.assertRaises(ValueError):
                    decide_assessment('CONFIRMED', assessment)

    def test_rejects_non_mapping_assessments(self):
        for assessment in (
                None, 'assessment', b'assessment', 0, 1, True, False, [],
                ['verdict', 'REPRODUCED'], ('verdict', 'REPRODUCED'), {},
                {'REPRODUCED'}, object(),
        ):
            with self.subTest(assessment=assessment):
                with self.assertRaises(ValueError):
                    decide_assessment('CONFIRMED', assessment)

    def test_validates_fields_like_decide(self):
        for static in ('REVIEW', 'confirmed', '', None, 0, True, [], {}):
            with self.subTest(static=static):
                with self.assertRaises(ValueError):
                    decide_assessment(
                        static,
                        {'verdict': 'REPRODUCED',
                         'evidence_conflict': False})
        for dynamic in ('REVIEW', 'reproduced', 'REPRODUCED ', '', None, 0,
                        True, [], {}):
            with self.subTest(dynamic=dynamic):
                with self.assertRaises(ValueError):
                    decide_assessment(
                        'CONFIRMED',
                        {'verdict': dynamic, 'evidence_conflict': False})
        for flag in (0, 1, None, 'True', 'false', '', [], {}, object()):
            with self.subTest(evidence_conflict=flag):
                with self.assertRaises(ValueError):
                    decide_assessment(
                        'LIKELY_TRUE',
                        {'verdict': 'NOT_REPRODUCED',
                         'evidence_conflict': flag})

    def test_forwards_review_reasons_from_the_assessment(self):
        for reason in REVIEW_REASONS:
            for static in STATIC_VERDICTS:
                with self.subTest(reason=reason, static=static):
                    assessment = {
                        'verdict': 'REPRODUCED',
                        'evidence_conflict': False,
                        'review_reasons': (reason,),
                    }
                    self.assertEqual(
                        decide_assessment(static, assessment),
                        ('REVIEW', 'NONE'))
        combined = {
            'verdict': 'NOT_REPRODUCED',
            'evidence_conflict': False,
            'review_reasons': list(REVIEW_REASONS),
        }
        self.assertEqual(decide_assessment('CONFIRMED', combined),
                         ('REVIEW', 'NONE'))
        empty = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'review_reasons': [],
        }
        self.assertEqual(decide_assessment('CONFIRMED', empty),
                         ('CONFIRMED', 'BOTH'))

    def test_rejects_invalid_assessment_review_reasons(self):
        invalid = (
            ('UNKNOWN',), ('version_mismatch',), ('',),
            ('VERSION_MISMATCH', 'VERSION_MISMATCH'),
            ('VERSION_MISMATCH', 7), 'VERSION_MISMATCH', b'VERSION_MISMATCH',
            0, True, object(),
        )
        for reasons in invalid:
            with self.subTest(review_reasons=reasons):
                assessment = {
                    'verdict': 'REPRODUCED',
                    'evidence_conflict': False,
                    'review_reasons': reasons,
                }
                with self.assertRaises(ValueError):
                    decide_assessment('CONFIRMED', assessment)
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'review_reasons': None,
        }
        with self.assertRaises(ValueError):
            decide_assessment('CONFIRMED', assessment)

    def test_accepts_any_mapping_and_ignores_unrelated_fields(self):
        mapping = types.MappingProxyType({
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'review_reasons': ('VERSION_MISMATCH',),
            'note': 'unrelated field',
        })
        self.assertEqual(decide_assessment('CONFIRMED', mapping),
                         ('REVIEW', 'NONE'))
        plain = types.MappingProxyType({
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'note': 'unrelated field',
        })
        self.assertEqual(decide_assessment('CONFIRMED', plain),
                         ('CONFIRMED', 'BOTH'))

    def test_adapter_does_not_mutate_the_assessment(self):
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': True,
            'review_reasons': ['VERSION_MISMATCH'],
        }
        snapshot = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': True,
            'review_reasons': ['VERSION_MISMATCH'],
        }
        self.assertEqual(decide_assessment('CONFIRMED', assessment),
                         ('REVIEW', 'NONE'))
        self.assertEqual(assessment, snapshot)


class ResolveAssessmentTests(unittest.TestCase):
    @staticmethod
    def review_assessment(**extra):
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'review_reasons': (
                'INVALID_EVIDENCE_REFERENCE', 'VERSION_MISMATCH'),
        }
        assessment.update(extra)
        return assessment

    def test_review_result_fields(self):
        gaps = ['target line evidence reference is invalid',
                'counter-evidence review is missing']
        result = resolve_assessment(
            'CONFIRMED', self.review_assessment(), missing_info=gaps)
        self.assertEqual(set(result), STRUCTURED_RESULT_KEYS)
        self.assertIsInstance(result['verdict'], str)
        self.assertIsInstance(result['basis'], str)
        self.assertEqual(result['verdict'], 'REVIEW')
        self.assertEqual(result['basis'], 'NONE')
        self.assertIs(result['review_required'], True)
        self.assertEqual(result['review_reasons'],
                         ['INVALID_EVIDENCE_REFERENCE', 'VERSION_MISMATCH'])
        self.assertIsInstance(result['review_reasons'], list)
        self.assertEqual(json.loads(json.dumps(result))['review_reasons'],
                         ['INVALID_EVIDENCE_REFERENCE', 'VERSION_MISMATCH'])
        self.assertEqual(result['missing_info'], gaps)
        self.assertIsNot(result['missing_info'], gaps)

    def test_one_review_then_inconclusive_preserves_reasons_and_gaps(self):
        assessment = self.review_assessment()
        gaps = ['target line evidence reference is invalid',
                'counter-evidence review is missing']
        first = resolve_assessment('CONFIRMED', assessment, missing_info=gaps)
        self.assertEqual(
            (first['verdict'], first['basis'], first['review_required']),
            ('REVIEW', 'NONE', True))
        after = resolve_assessment(
            'CONFIRMED', assessment, independent_review_done=True,
            missing_info=gaps)
        self.assertEqual(set(after), STRUCTURED_RESULT_KEYS)
        self.assertEqual(
            (after['verdict'], after['basis'], after['review_required']),
            ('INCONCLUSIVE', 'NONE', False))
        self.assertEqual(after['review_reasons'],
                         ['INVALID_EVIDENCE_REFERENCE', 'VERSION_MISMATCH'])
        self.assertEqual(after['missing_info'], gaps)
        self.assertIsNot(after['missing_info'], gaps)
        self.assertIsNot(after['missing_info'], first['missing_info'])
        # A second call after the one independent review is idempotent.
        again = resolve_assessment(
            'CONFIRMED', assessment, independent_review_done=True,
            missing_info=gaps)
        self.assertEqual(again, after)
        self.assertIsNot(again['missing_info'], after['missing_info'])

    def test_each_review_reason_forces_structured_review(self):
        for reason in REVIEW_REASONS:
            with self.subTest(reason=reason):
                assessment = {
                    'verdict': 'REPRODUCED',
                    'evidence_conflict': False,
                    'review_reasons': (reason,),
                }
                first = resolve_assessment('CONFIRMED', assessment,
                                           missing_info=['gap'])
                self.assertEqual(
                    (first['verdict'], first['basis'],
                     first['review_required']),
                    ('REVIEW', 'NONE', True))
                self.assertEqual(first['review_reasons'], [reason])
                after = resolve_assessment(
                    'CONFIRMED', assessment, independent_review_done=True,
                    missing_info=['gap'])
                self.assertEqual(
                    (after['verdict'], after['basis'],
                     after['review_required']),
                    ('INCONCLUSIVE', 'NONE', False))
                self.assertEqual(after['review_reasons'], [reason])
                self.assertEqual(after['missing_info'], ['gap'])

    def test_conflict_alone_forces_structured_review_and_preserves_gaps(self):
        for static in STATIC_VERDICTS:
            with self.subTest(static=static):
                first = resolve_assessment(
                    static, CONFLICT_ASSESSMENT,
                    missing_info=['conflict needs independent review'])
                self.assertEqual(
                    (first['verdict'], first['basis'],
                     first['review_required']),
                    ('REVIEW', 'NONE', True))
                self.assertEqual(first['review_reasons'], [])
                self.assertEqual(first['missing_info'],
                                 ['conflict needs independent review'])
                after = resolve_assessment(
                    static, CONFLICT_ASSESSMENT,
                    independent_review_done=True,
                    missing_info=['conflict needs independent review'])
                self.assertEqual(
                    (after['verdict'], after['basis'],
                     after['review_required']),
                    ('INCONCLUSIVE', 'NONE', False))
                self.assertEqual(after['review_reasons'], [])
                self.assertEqual(after['missing_info'],
                                 ['conflict needs independent review'])

    def test_all_matrix_cells_follow_the_structured_review_contract(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                assessment = {
                    'verdict': dynamic,
                    'evidence_conflict': False,
                }
                expected_verdict, expected_basis = EXPECTED_DECISIONS[
                    (static, dynamic)]
                with self.subTest(static=static, dynamic=dynamic):
                    first = resolve_assessment(static, assessment)
                    self.assertEqual(set(first), STRUCTURED_RESULT_KEYS)
                    self.assertEqual(
                        (first['verdict'], first['basis']),
                        (expected_verdict, expected_basis))
                    self.assertIs(first['review_required'],
                                  expected_verdict == 'REVIEW')
                    self.assertEqual(first['review_reasons'], [])
                    self.assertEqual(first['missing_info'], [])
                    self.assertIsInstance(first['missing_info'], list)
                    after = resolve_assessment(
                        static, assessment, independent_review_done=True)
                    if expected_verdict == 'REVIEW':
                        expected_after = ('INCONCLUSIVE', 'NONE')
                    else:
                        expected_after = (expected_verdict, expected_basis)
                    self.assertEqual(
                        (after['verdict'], after['basis']), expected_after)
                    self.assertIs(after['review_required'], False)
                    self.assertEqual(after['review_reasons'], [])
                    self.assertEqual(after['missing_info'], [])
                    # Repeating after review is idempotent for every cell.
                    self.assertEqual(
                        resolve_assessment(static, assessment,
                                           independent_review_done=True),
                        after)

    def test_already_decided_paths_preserve_reasons_gaps_and_ignore_review(self):
        assessment = {
            'verdict': 'REPRODUCED',
            'evidence_conflict': False,
        }
        gaps = ['optional follow-up note']
        for static, expected in (
                ('CONFIRMED', ('CONFIRMED', 'BOTH')),
                ('LIKELY_TRUE', ('CONFIRMED', 'DYNAMIC_ONLY')),
                ('INCONCLUSIVE', ('CONFIRMED', 'DYNAMIC_ONLY'))):
            with self.subTest(static=static):
                for done in (False, True):
                    result = resolve_assessment(
                        static, assessment,
                        independent_review_done=done, missing_info=gaps)
                    self.assertEqual(
                        (result['verdict'], result['basis']), expected)
                    self.assertIs(result['review_required'], False)
                    self.assertEqual(result['review_reasons'], [])
                    self.assertEqual(result['missing_info'], gaps)
                    self.assertIsNot(result['missing_info'], gaps)
        non_reproduced = {
            'verdict': 'NOT_REPRODUCED',
            'evidence_conflict': False,
        }
        for done in (False, True):
            result = resolve_assessment(
                'LIKELY_TRUE', non_reproduced,
                independent_review_done=done, missing_info=gaps)
            self.assertEqual(
                (result['verdict'], result['basis']),
                ('LIKELY_TRUE', 'NONE'))
            self.assertIs(result['review_required'], False)
            self.assertEqual(result['review_reasons'], [])
            self.assertEqual(result['missing_info'], gaps)
            self.assertIsNot(result['missing_info'], gaps)

    def test_missing_info_is_copied_and_never_aliased(self):
        assessment = CONFLICT_ASSESSMENT
        source = ['gap one', 'gap two']
        first = resolve_assessment('CONFIRMED', assessment,
                                   missing_info=source)
        expected = ['gap one', 'gap two']
        self.assertEqual(first['missing_info'], expected)
        self.assertIsNot(first['missing_info'], source)
        source.append('added after the call')
        self.assertEqual(first['missing_info'], expected)
        first['missing_info'].append('changed result')
        self.assertEqual(source, ['gap one', 'gap two', 'added after the call'])
        second = resolve_assessment('CONFIRMED', assessment,
                                    missing_info=expected)
        self.assertEqual(second['missing_info'], expected)
        self.assertIsNot(second['missing_info'], expected)
        self.assertIsNot(second['missing_info'], first['missing_info'])
        after = resolve_assessment(
            'CONFIRMED', assessment, independent_review_done=True,
            missing_info=source)
        self.assertEqual(after['missing_info'], source)
        self.assertIsNot(after['missing_info'], source)
        after['missing_info'].append('changed after result')
        self.assertEqual(after['missing_info'][-1], 'changed after result')
        self.assertNotIn('changed after result', source)

    def test_tuple_missing_info_is_accepted_and_returned_as_a_fresh_list(self):
        gaps = ('gap one', 'gap two')
        first = resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT,
                                   missing_info=gaps)
        self.assertEqual(first['missing_info'], ['gap one', 'gap two'])
        self.assertIsInstance(first['missing_info'], list)
        after = resolve_assessment(
            'CONFIRMED', CONFLICT_ASSESSMENT, independent_review_done=True,
            missing_info=gaps)
        self.assertEqual(after['missing_info'], ['gap one', 'gap two'])
        self.assertIsInstance(after['missing_info'], list)
        self.assertIsNot(after['missing_info'], first['missing_info'])

    def test_empty_and_none_missing_info_become_empty_lists(self):
        for assessment in (CONFLICT_ASSESSMENT,
                           self.review_assessment(),
                           {'verdict': 'REPRODUCED',
                            'evidence_conflict': False},
                           {'verdict': 'NOT_REPRODUCED',
                            'evidence_conflict': False}):
            static = ('CONFIRMED' if assessment['verdict'] == 'REPRODUCED'
                      else 'LIKELY_TRUE')
            for done in (False, True):
                results = []
                for missing_info in (None, [], ()):
                    with self.subTest(assessment=assessment, done=done,
                                      missing_info=missing_info):
                        result = resolve_assessment(
                            static, assessment,
                            independent_review_done=done,
                            missing_info=missing_info)
                        self.assertEqual(result['missing_info'], [])
                        self.assertIsInstance(result['missing_info'], list)
                        results.append(result)
                self.assertIsNot(results[0]['missing_info'],
                                 results[1]['missing_info'])
                self.assertIsNot(results[1]['missing_info'],
                                 results[2]['missing_info'])

    def test_rejects_invalid_missing_info_on_every_path(self):
        invalid = (
            'gap', '', '   ',
            ['gap', ''], ['gap', '  '], ['gap', None], ['gap', 7],
            ['gap', b'bytes'], ('gap', 1), {'gap'}, {'gap': 'value'},
            0, 1, True, False, object(), iter(['gap']),
        )
        assessments = (
            (CONFLICT_ASSESSMENT, 'CONFIRMED'),
            (self.review_assessment(), 'CONFIRMED'),
            ({'verdict': 'REPRODUCED', 'evidence_conflict': False},
             'CONFIRMED'),
            ({'verdict': 'NOT_REPRODUCED', 'evidence_conflict': False},
             'LIKELY_TRUE'),
        )
        for assessment, static in assessments:
            for done in (False, True):
                with self.subTest(assessment=assessment, done=done):
                    with self.assertRaises(ValueError):
                        resolve_assessment(
                            static, assessment,
                            independent_review_done=done,
                            missing_info=invalid[0])
        for missing_info in invalid:
            with self.subTest(missing_info=missing_info):
                with self.assertRaises(ValueError):
                    resolve_assessment(
                        'CONFIRMED', CONFLICT_ASSESSMENT,
                        missing_info=missing_info)
                with self.assertRaises(ValueError):
                    resolve_assessment(
                        'CONFIRMED', CONFLICT_ASSESSMENT,
                        independent_review_done=True,
                        missing_info=missing_info)
                with self.assertRaises(ValueError):
                    resolve_assessment(
                        'CONFIRMED',
                        {'verdict': 'REPRODUCED',
                         'evidence_conflict': False},
                        missing_info=missing_info)

    def test_validation_and_keyword_only_flags(self):
        for flag in (0, 1, None, 'true', 'false', [], {}, object()):
            with self.subTest(independent_review_done=flag):
                with self.assertRaises(ValueError):
                    resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT,
                                       independent_review_done=flag)
                with self.assertRaises(ValueError):
                    resolve_assessment(
                        'CONFIRMED',
                        {'verdict': 'REPRODUCED',
                         'evidence_conflict': False},
                        independent_review_done=flag)
        with self.assertRaises(TypeError):
            resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT, True)
        with self.assertRaises(TypeError):
            resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT, False,
                               ['gap'])
        with self.assertRaises(TypeError):
            resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT, False, [],
                               [])
        for assessment in (None, [], 'assessment', {}, {'verdict': 'REPRODUCED'},
                           {'evidence_conflict': True}):
            with self.subTest(assessment=assessment):
                with self.assertRaises(ValueError):
                    resolve_assessment('CONFIRMED', assessment)
        with self.assertRaises(ValueError):
            resolve_assessment('REVIEW', CONFLICT_ASSESSMENT)
        with self.assertRaises(ValueError):
            resolve_assessment(
                'CONFIRMED',
                {'verdict': 'REVIEW', 'evidence_conflict': False})
        with self.assertRaises(ValueError):
            resolve_assessment(
                'CONFIRMED',
                {'verdict': 'REPRODUCED', 'evidence_conflict': 1})
        with self.assertRaises(ValueError):
            resolve_assessment(
                'CONFIRMED',
                {'verdict': 'REPRODUCED', 'evidence_conflict': False,
                 'review_reasons': ('UNKNOWN',)})

    def test_invalid_missing_info_does_not_hide_invalid_flags(self):
        with self.assertRaises(ValueError):
            resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT,
                               independent_review_done=1, missing_info=[''])
        with self.assertRaises(ValueError):
            resolve_assessment('CONFIRMED', CONFLICT_ASSESSMENT,
                               missing_info=['gap', ''])


class ResolveTests(unittest.TestCase):
    def test_one_independent_review_is_the_maximum(self):
        review_cases = 0
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                for conflict in (False, True):
                    with self.subTest(static=static, dynamic=dynamic,
                                      evidence_conflict=conflict):
                        expected = decide(static, dynamic,
                                          evidence_conflict=conflict)
                        first = resolve(static, dynamic,
                                        evidence_conflict=conflict)
                        self.assertEqual(first, expected)
                        after_review = resolve(
                            static, dynamic, evidence_conflict=conflict,
                            independent_review_done=True)
                        if first[0] == 'REVIEW':
                            review_cases += 1
                            self.assertEqual(after_review,
                                             ('INCONCLUSIVE', 'NONE'))
                            self.assertNotEqual(after_review[0], 'REVIEW')
                            # Asking again after the one review is idempotent:
                            # it never schedules another review or confirms.
                            self.assertEqual(
                                resolve(static, dynamic,
                                        evidence_conflict=conflict,
                                        independent_review_done=True),
                                after_review)
                        else:
                            self.assertEqual(after_review, first)
                        self.assertNotEqual(first,
                                            ('CONFIRMED', 'NONE'))
                        self.assertNotEqual(after_review,
                                            ('CONFIRMED', 'NONE'))
                        self.assertTrue(all(isinstance(part, str)
                                            for part in first + after_review))
        # 2 matrix rows ask for review; every conflicted evidence row does too.
        self.assertEqual(review_cases, 2 + 40)

    def test_specific_review_resolutions(self):
        self.assertEqual(
            resolve('FALSE_POSITIVE', 'REPRODUCED'),
            ('REVIEW', 'NONE'))
        self.assertEqual(
            resolve('FALSE_POSITIVE', 'REPRODUCED',
                    independent_review_done=True),
            ('INCONCLUSIVE', 'NONE'))
        self.assertEqual(
            resolve('CONFIRMED', 'REPRODUCED', evidence_conflict=True),
            ('REVIEW', 'NONE'))
        self.assertEqual(
            resolve('CONFIRMED', 'REPRODUCED', evidence_conflict=True,
                    independent_review_done=True),
            ('INCONCLUSIVE', 'NONE'))
        self.assertEqual(
            resolve('LIKELY_TRUE', 'NOT_REPRODUCED',
                    evidence_conflict=True, independent_review_done=True),
            ('INCONCLUSIVE', 'NONE'))
        self.assertEqual(
            resolve('LIKELY_TRUE', 'NOT_REPRODUCED'),
            ('LIKELY_TRUE', 'NONE'))
        self.assertEqual(
            resolve('CONFIRMED', 'REPRODUCED'),
            ('CONFIRMED', 'BOTH'))
        self.assertEqual(
            resolve('CONFIRMED', 'BUILD_FAILED',
                    independent_review_done=True),
            ('CONFIRMED', 'STATIC_ONLY'))

    def test_tuple_resolver_honors_review_reasons(self):
        for reason in REVIEW_REASONS:
            with self.subTest(reason=reason):
                self.assertEqual(
                    resolve('CONFIRMED', 'REPRODUCED',
                            review_reasons=(reason,)),
                    ('REVIEW', 'NONE'))
                self.assertEqual(
                    resolve('CONFIRMED', 'REPRODUCED',
                            review_reasons=(reason,),
                            independent_review_done=True),
                    ('INCONCLUSIVE', 'NONE'))
        self.assertEqual(
            resolve('CONFIRMED', 'REPRODUCED',
                    review_reasons=('VERSION_MISMATCH',),
                    independent_review_done=False),
            ('REVIEW', 'NONE'))
        for reasons in (('UNKNOWN',), 'VERSION_MISMATCH',
                        ('VERSION_MISMATCH', 'VERSION_MISMATCH'), None):
            with self.subTest(review_reasons=reasons):
                with self.assertRaises(ValueError):
                    resolve('CONFIRMED', 'REPRODUCED',
                            review_reasons=reasons)

    def test_conflict_flag_remains_validated_by_resolve(self):
        for flag in (0, 1, None, 'true', [], object()):
            with self.subTest(evidence_conflict=flag):
                with self.assertRaises(ValueError):
                    resolve('CONFIRMED', 'REPRODUCED',
                            evidence_conflict=flag)

    def test_review_flag_is_keyword_only_and_exact_bool(self):
        with self.assertRaises(TypeError):
            resolve('FALSE_POSITIVE', 'REPRODUCED', True)
        with self.assertRaises(TypeError):
            resolve('FALSE_POSITIVE', 'REPRODUCED', False, True)
        for flag in (0, 1, None, 'true', [], {}, object()):
            with self.subTest(independent_review_done=flag):
                with self.assertRaises(ValueError):
                    resolve('FALSE_POSITIVE', 'REPRODUCED',
                            independent_review_done=flag)

    def test_resolve_validates_static_and_dynamic_as_decide_does(self):
        for static, dynamic in (
                ('REVIEW', 'REPRODUCED'),
                ('CONFIRMED', 'REVIEW'),
                ('UNKNOWN', 'REPRODUCED'),
                ('CONFIRMED', 'UNKNOWN'),
                (None, 'REPRODUCED'),
                ('CONFIRMED', None),
        ):
            with self.subTest(static=static, dynamic=dynamic):
                with self.assertRaises(ValueError):
                    resolve(static, dynamic)
                with self.assertRaises(ValueError):
                    resolve(static, dynamic, independent_review_done=True)

    def test_no_confidence_or_probability_api_is_exposed(self):
        for function in (decide, resolve, decide_assessment,
                         resolve_assessment):
            parameters = inspect.signature(function).parameters
            self.assertFalse(any(
                'confidence' in name.lower() or 'probability' in name.lower()
                for name in parameters))
        public_names = [name for name in dir(verdict_module)
                        if not name.startswith('_')]
        self.assertFalse(any(
            'confidence' in name.lower() or 'probability' in name.lower()
            for name in public_names))
        for result in (resolve('CONFIRMED', 'REPRODUCED'),
                       resolve('FALSE_POSITIVE', 'REPRODUCED'),
                       resolve('FALSE_POSITIVE', 'REPRODUCED',
                               independent_review_done=True)):
            self.assertTrue(all(isinstance(part, str) for part in result))
        structured = resolve_assessment('CONFIRMED',
                                        CONFLICT_ASSESSMENT)
        self.assertFalse(any(
            'confidence' in key.lower() or 'probability' in key.lower()
            for key in structured))


if __name__ == '__main__':
    unittest.main()

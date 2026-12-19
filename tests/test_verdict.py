"""Tests for conservative verdicts and bounded independent review routing."""

import inspect
import unittest

from observations import assess
import verdict as verdict_module
from verdict import decide, resolve


STATIC_VERDICTS = (
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
)

DYNAMIC_VERDICTS = (
    'REPRODUCED',
    'NOT_REPRODUCED',
    'NOT_COVERED',
    'COVERAGE_UNKNOWN',
    'BUILD_FAILED',
    'EXECUTION_FAILED',
    'NO_TEST_AVAILABLE',
    'INCONCLUSIVE',
)


def expected_decision(static, dynamic):
    """The design section 5 matrix, including its internal review action."""
    if dynamic == 'REPRODUCED':
        if static in ('LIKELY_FALSE', 'FALSE_POSITIVE'):
            return ('REVIEW', 'NONE')
        return ('CONFIRMED',
                'BOTH' if static == 'CONFIRMED' else 'DYNAMIC_ONLY')
    if static == 'CONFIRMED':
        return ('CONFIRMED', 'STATIC_ONLY')
    return (static, 'NONE')


class DecideTests(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(decide('FALSE_POSITIVE', 'REPRODUCED'),
                         ('REVIEW', 'NONE'))
        self.assertEqual(decide('LIKELY_TRUE', 'NOT_REPRODUCED'),
                         ('LIKELY_TRUE', 'NONE'))
        self.assertEqual(decide('CONFIRMED', 'REPRODUCED'),
                         ('CONFIRMED', 'BOTH'))

    def test_full_static_by_dynamic_matrix(self):
        seen = 0
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                with self.subTest(static=static, dynamic=dynamic):
                    result = decide(static, dynamic)
                    self.assertEqual(result,
                                     expected_decision(static, dynamic))
                    self.assertIsInstance(result, tuple)
                    self.assertEqual(len(result), 2)
                    self.assertTrue(all(isinstance(part, str)
                                        for part in result))
                    seen += 1
        self.assertEqual(seen, 40)

    def test_basis_is_only_used_for_confirmed_and_review_is_an_action(self):
        for static in STATIC_VERDICTS:
            for dynamic in DYNAMIC_VERDICTS:
                with self.subTest(static=static, dynamic=dynamic):
                    verdict, basis = decide(static, dynamic)
                    self.assertNotEqual((verdict, basis),
                                        ('CONFIRMED', 'NONE'))
                    if verdict == 'CONFIRMED':
                        self.assertIn(basis, ('STATIC_ONLY', 'DYNAMIC_ONLY',
                                              'BOTH'))
                    else:
                        self.assertEqual(basis, 'NONE')
                    if verdict == 'REVIEW':
                        self.assertEqual(basis, 'NONE')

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
        for function in (decide, resolve):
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


if __name__ == '__main__':
    unittest.main()

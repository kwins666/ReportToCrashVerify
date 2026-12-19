"""Tests for conservative classification of dynamic observations."""

import unittest

from observations import (
    BUILD_FAILED,
    COVERAGE_UNKNOWN,
    EXECUTION_FAILED,
    INCONCLUSIVE,
    NO_TEST_AVAILABLE,
    NOT_COVERED,
    NOT_REPRODUCED,
    REPRODUCED,
    classify,
)


class ClassifyTests(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(classify('COMPLETED', None, False), 'COVERAGE_UNKNOWN')
        self.assertEqual(classify('COMPLETED', False, False), 'NOT_COVERED')
        self.assertEqual(classify('BUILD_FAILED', True, False), 'BUILD_FAILED')

    def test_only_completed_with_related_true_is_reproduced(self):
        for covered in (True, False, None):
            with self.subTest(covered=covered):
                self.assertEqual(classify('COMPLETED', covered, True),
                                 REPRODUCED)

    def test_missing_related_judgement_is_inconclusive(self):
        for covered in (True, False, None):
            with self.subTest(covered=covered):
                self.assertEqual(classify('COMPLETED', covered, None),
                                 INCONCLUSIVE)

    def test_unrelated_exception_with_reliable_coverage_is_not_reproduced(self):
        # A completed run that reliably covered the target but observed no
        # related anomaly is a negative observation, not a reproduction.
        self.assertEqual(classify('COMPLETED', True, False), NOT_REPRODUCED)

    def test_uncovered_target_line_is_not_covered_even_if_function_was_hit(self):
        # Function-level coverage is not target coverage.  Reliable line
        # evidence saying the target was not covered maps to NOT_COVERED.
        self.assertEqual(classify('COMPLETED', False, False), NOT_COVERED)

    def test_function_coverage_without_target_line_evidence_is_unknown(self):
        # A hit on the containing function without reliable target-line
        # evidence must be passed as covered=None, never as True.
        self.assertEqual(classify('COMPLETED', None, False), COVERAGE_UNKNOWN)

    def test_partial_target_coverage_is_unverified(self):
        # Partial coverage of the target cannot be treated as reliable target
        # coverage and must not become a negative observation.
        result = classify('COMPLETED', None, False)
        self.assertEqual(result, COVERAGE_UNKNOWN)
        self.assertNotEqual(result, NOT_REPRODUCED)

    def test_failure_statuses_propagate_regardless_of_flags(self):
        for status in (BUILD_FAILED, EXECUTION_FAILED, NO_TEST_AVAILABLE):
            for covered in (True, False, None):
                for related in (True, False, None):
                    with self.subTest(status=status, covered=covered,
                                      related=related):
                        self.assertEqual(classify(status, covered, related),
                                         status)

    def test_non_completed_statuses_are_inconclusive(self):
        for status in ('INTERRUPTED', 'BLOCKED', 'FAILED', 'SKIPPED',
                       'PENDING', 'RUNNING', 'INCONCLUSIVE'):
            for covered in (True, False, None):
                for related in (True, False, None):
                    with self.subTest(status=status, covered=covered,
                                      related=related):
                        self.assertEqual(classify(status, covered, related),
                                         INCONCLUSIVE)

    def test_rejects_invalid_status_values(self):
        for status in (None, True, 1, '', 'completed', 'UNKNOWN',
                       'REPRODUCED', 'NOT_REPRODUCED', 'NOT_COVERED',
                       'COVERAGE_UNKNOWN', [], ['COMPLETED'], {},
                       b'COMPLETED'):
            with self.subTest(status=repr(status)):
                with self.assertRaises(ValueError):
                    classify(status, True, False)

    def test_rejects_invalid_related_flag_values(self):
        for related in ('true', 'false', 1, 0, [], {}, set(), object()):
            with self.subTest(related=repr(related)):
                with self.assertRaises(ValueError):
                    classify('COMPLETED', True, related)

    def test_rejects_invalid_coverage_flag_values(self):
        for covered in ('true', 'false', 1, 0, [], {}, set(), object()):
            with self.subTest(covered=repr(covered)):
                with self.assertRaises(ValueError):
                    classify('COMPLETED', covered, False)

    def test_invalid_flags_are_rejected_even_when_outcome_ignores_them(self):
        cases = [
            ('COMPLETED', 'unknown', True),
            ('COMPLETED', 'unknown', None),
            ('INTERRUPTED', 'unknown', False),
            ('INTERRUPTED', True, 'unknown'),
        ]
        for status, covered, related in cases:
            with self.subTest(status=status, covered=covered,
                              related=related):
                with self.assertRaises(ValueError):
                    classify(status, covered, related)

    def test_failure_statuses_propagate_even_with_invalid_flags(self):
        for status in (BUILD_FAILED, EXECUTION_FAILED, NO_TEST_AVAILABLE):
            with self.subTest(status=status):
                self.assertEqual(classify(status, 'unknown', 'unknown'), status)


if __name__ == '__main__':
    unittest.main()

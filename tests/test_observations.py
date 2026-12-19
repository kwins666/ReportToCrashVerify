"""Tests for conservative classification of dynamic observations."""

import unittest

from observations import (
    BUILD_FAILED,
    COVERAGE_UNKNOWN,
    EXECUTION_FAILED,
    EXECUTION_STATUSES,
    INCONCLUSIVE,
    NO_TEST_AVAILABLE,
    NOT_COVERED,
    NOT_REPRODUCED,
    REPRODUCED,
    assess,
    classify,
    coverage_flag,
    record_observation,
)


class ClassifyTests(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(classify('COMPLETED', None, False), 'COVERAGE_UNKNOWN')
        self.assertEqual(classify('COMPLETED', False, False), 'NOT_COVERED')
        self.assertEqual(classify('BUILD_FAILED', True, False), 'BUILD_FAILED')

    def test_related_true_is_reproduced_only_when_not_reliably_uncovered(self):
        for covered in (True, None):
            with self.subTest(covered=covered):
                self.assertEqual(classify('COMPLETED', covered, True),
                                 REPRODUCED)
        # Related anomaly plus reliable evidence that the target was not
        # covered is contradictory, not a reproduction.
        self.assertEqual(classify('COMPLETED', False, True), INCONCLUSIVE)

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
        result = classify('COMPLETED', coverage_flag('partial'), False)
        self.assertEqual(result, COVERAGE_UNKNOWN)
        self.assertNotEqual(result, NOT_REPRODUCED)

    def test_function_only_coverage_is_unverified(self):
        result = classify('COMPLETED', coverage_flag('function_only'), False)
        self.assertEqual(result, COVERAGE_UNKNOWN)

    def test_failure_statuses_propagate_with_valid_flags(self):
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

    def test_invalid_flags_are_rejected_for_every_recognized_status(self):
        # Failure statuses propagate only with valid flags; validation happens
        # before any early return.
        for status in EXECUTION_STATUSES:
            for covered, related in (('unknown', False), (True, 'unknown')):
                with self.subTest(status=status, covered=covered,
                                  related=related):
                    with self.assertRaises(ValueError):
                        classify(status, covered, related)


class AssessTests(unittest.TestCase):
    def test_assess_reports_verdict_and_evidence_conflict_for_completed(self):
        cases = [
            (True, True, REPRODUCED, False),
            (None, True, REPRODUCED, False),
            (False, True, INCONCLUSIVE, True),
            (True, False, NOT_REPRODUCED, False),
            (False, False, NOT_COVERED, False),
            (None, False, COVERAGE_UNKNOWN, False),
            (True, None, INCONCLUSIVE, False),
            (False, None, INCONCLUSIVE, False),
            (None, None, INCONCLUSIVE, False),
        ]
        for covered, related, verdict, conflict in cases:
            with self.subTest(covered=covered, related=related):
                self.assertEqual(
                    assess('COMPLETED', covered, related),
                    {'verdict': verdict, 'evidence_conflict': conflict},
                )

    def test_evidence_conflict_is_the_raw_flag_contradiction(self):
        # The flag records related=True with covered=False even when the
        # execution status already gates the verdict.
        self.assertEqual(
            assess(BUILD_FAILED, False, True),
            {'verdict': BUILD_FAILED, 'evidence_conflict': True},
        )
        self.assertEqual(
            assess('INTERRUPTED', False, True),
            {'verdict': INCONCLUSIVE, 'evidence_conflict': True},
        )

    def test_assess_agrees_with_classify_for_every_status_and_flag(self):
        for status in EXECUTION_STATUSES:
            for covered in (True, False, None):
                for related in (True, False, None):
                    with self.subTest(status=status, covered=covered,
                                      related=related):
                        self.assertEqual(
                            assess(status, covered, related)['verdict'],
                            classify(status, covered, related),
                        )


class CoverageFlagTests(unittest.TestCase):
    def test_maps_levels_to_tri_state_target_coverage(self):
        for level in ('full', 'fully_covered', 'target_covered'):
            with self.subTest(level=level):
                self.assertIs(coverage_flag(level), True)
        for level in ('uncovered', 'none'):
            with self.subTest(level=level):
                self.assertIs(coverage_flag(level), False)
        for level in ('function_only', 'partial', 'unknown'):
            with self.subTest(level=level):
                self.assertIsNone(coverage_flag(level))

    def test_normalized_levels_drive_classification(self):
        self.assertEqual(
            classify('COMPLETED', coverage_flag('full'), False),
            NOT_REPRODUCED,
        )
        self.assertEqual(
            classify('COMPLETED', coverage_flag('uncovered'), False),
            NOT_COVERED,
        )
        self.assertEqual(
            classify('COMPLETED', coverage_flag('unknown'), False),
            COVERAGE_UNKNOWN,
        )
        self.assertEqual(
            assess('COMPLETED', coverage_flag('uncovered'), True),
            {'verdict': INCONCLUSIVE, 'evidence_conflict': True},
        )
        self.assertEqual(
            classify('COMPLETED', coverage_flag('function_only'), True),
            REPRODUCED,
        )

    def test_rejects_invalid_level_types_and_values(self):
        for level in (None, True, False, 1, 0, [], {}, set(), object(),
                      '', ' full ', 'FULL', 'covered', 'target',
                      'reliable', 'unverified'):
            with self.subTest(level=repr(level)):
                with self.assertRaises(ValueError):
                    coverage_flag(level)


class RecordObservationTests(unittest.TestCase):
    def test_record_preserves_every_field_independently(self):
        self.assertEqual(
            record_observation('COMPLETED', 7, 'COMPLETED', True, False),
            {
                'collection_status': 'COMPLETED',
                'process_exit_code': 7,
                'target_status': 'COMPLETED',
                'covered': True,
                'related': False,
                'dynamic_verdict': NOT_REPRODUCED,
                'evidence_conflict': False,
            },
        )

    def test_completed_collection_keeps_raw_exit_code(self):
        for code in (0, 1, 7, -9, None):
            with self.subTest(code=code):
                record = record_observation(
                    'COMPLETED', code, 'COMPLETED', True, False)
                self.assertEqual(record['process_exit_code'], code)
                self.assertEqual(record['collection_status'], 'COMPLETED')
                self.assertEqual(record['dynamic_verdict'], NOT_REPRODUCED)

    def test_nonzero_target_exit_is_not_collection_failure(self):
        for code in (1, 139, 255):
            with self.subTest(code=code):
                record = record_observation(
                    'COMPLETED', code, 'COMPLETED', None, False)
                self.assertEqual(record['collection_status'], 'COMPLETED')
                self.assertEqual(record['process_exit_code'], code)
                self.assertEqual(record['dynamic_verdict'], COVERAGE_UNKNOWN)
                self.assertNotEqual(record['dynamic_verdict'], EXECUTION_FAILED)

    def test_failed_collection_is_execution_failed_without_overwriting_raw_data(self):
        record = record_observation('FAILED', 0, 'COMPLETED', True, False)
        self.assertEqual(record['collection_status'], 'FAILED')
        self.assertEqual(record['process_exit_code'], 0)
        self.assertEqual(record['target_status'], 'COMPLETED')
        self.assertEqual(record['covered'], True)
        self.assertEqual(record['related'], False)
        self.assertEqual(record['dynamic_verdict'], EXECUTION_FAILED)
        self.assertEqual(record['evidence_conflict'], False)

    def test_failed_collection_overrides_target_verdict(self):
        for target in ('COMPLETED', BUILD_FAILED, 'INTERRUPTED', 'PENDING'):
            with self.subTest(target=target):
                record = record_observation(
                    'FAILED', None, target, False, False)
                self.assertEqual(record['dynamic_verdict'], EXECUTION_FAILED)
                self.assertEqual(record['target_status'], target)
                self.assertIsNone(record['process_exit_code'])

    def test_interrupted_collection_is_inconclusive_and_keeps_fields(self):
        record = record_observation('INTERRUPTED', -9, 'COMPLETED', True, True)
        self.assertEqual(record['collection_status'], 'INTERRUPTED')
        self.assertEqual(record['process_exit_code'], -9)
        self.assertEqual(record['target_status'], 'COMPLETED')
        self.assertEqual(record['covered'], True)
        self.assertEqual(record['related'], True)
        self.assertEqual(record['dynamic_verdict'], INCONCLUSIVE)
        self.assertEqual(record['evidence_conflict'], False)

    def test_completed_collection_uses_assess_for_contradiction(self):
        record = record_observation('COMPLETED', 0, 'COMPLETED', False, True)
        self.assertEqual(record['dynamic_verdict'], INCONCLUSIVE)
        self.assertEqual(record['evidence_conflict'], True)
        self.assertEqual(record['process_exit_code'], 0)
        self.assertEqual(record['covered'], False)
        self.assertEqual(record['related'], True)

    def test_completed_collection_with_unknown_coverage_and_related_anomaly(self):
        record = record_observation('COMPLETED', 0, 'COMPLETED', None, True)
        self.assertEqual(record['dynamic_verdict'], REPRODUCED)
        self.assertEqual(record['evidence_conflict'], False)

    def test_completed_collection_with_target_failure_status_keeps_exit_code(self):
        record = record_observation('COMPLETED', 0, 'BUILD_FAILED', None, None)
        self.assertEqual(record['target_status'], 'BUILD_FAILED')
        self.assertEqual(record['dynamic_verdict'], BUILD_FAILED)
        self.assertEqual(record['process_exit_code'], 0)
        self.assertEqual(record['collection_status'], 'COMPLETED')

    def test_target_status_is_normalized_before_classification(self):
        record = record_observation(
            'COMPLETED', 0, ' completed ', True, False)
        self.assertEqual(record['target_status'], 'COMPLETED')
        self.assertEqual(record['dynamic_verdict'], NOT_REPRODUCED)

    def test_rejects_invalid_collection_statuses(self):
        for collection_status in (None, True, 1, '', 'completed', 'OK',
                                  'SUCCESS', 'FAILED ', [], {}, b'COMPLETED'):
            with self.subTest(collection_status=repr(collection_status)):
                with self.assertRaises(ValueError):
                    record_observation(
                        collection_status, 0, 'COMPLETED', True, False)

    def test_rejects_invalid_process_exit_codes(self):
        for code in (True, False, 1.0, '1', '', [], {}, object()):
            with self.subTest(code=repr(code)):
                with self.assertRaises(ValueError):
                    record_observation('COMPLETED', code, 'COMPLETED',
                                       True, False)

    def test_rejects_invalid_target_statuses(self):
        for target in (None, True, 1, '', 'OK', 'REPRODUCED', [], {},
                       b'COMPLETED'):
            for collection_status in ('COMPLETED', 'FAILED', 'INTERRUPTED'):
                with self.subTest(target=repr(target),
                                  collection_status=collection_status):
                    with self.assertRaises(ValueError):
                        record_observation(
                            collection_status, 0, target, True, False)

    def test_rejects_invalid_flags_for_every_collection_status(self):
        for collection_status in ('COMPLETED', 'FAILED', 'INTERRUPTED'):
            for covered, related in (('true', False), (True, 1)):
                with self.subTest(collection_status=collection_status,
                                  covered=covered, related=related):
                    with self.assertRaises(ValueError):
                        record_observation(
                            collection_status, 0, 'COMPLETED',
                            covered, related)


if __name__ == '__main__':
    unittest.main()

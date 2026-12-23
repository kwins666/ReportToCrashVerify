"""Tests for the pure deterministic DQM v1 driver-quality evaluator."""

import unittest

from driver_quality import (
    ALL,
    G0,
    G1,
    G2,
    VALID,
    evaluate,
    reason_codes,
)


ALL_ITEMS = tuple(f'Q{i:02}' for i in range(1, 16))

STATUSES = ('PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE')

# Independent copy of the DQM v1 group membership from docs/design-v0.4.md.
EXPECTED_GROUPS = {
    'Q01': 'G0',
    'Q02': 'G0',
    'Q03': 'G0',
    'Q04': 'G0',
    'Q06': 'G0',
    'Q07': 'G1',
    'Q11': 'G1',
    'Q12': 'G1',
    'Q13': 'G1',
    'Q14': 'G1',
    'Q15': 'G1',
    'Q05': 'G2',
    'Q08': 'G2',
    'Q09': 'G2',
    'Q10': 'G2',
}

EXPECTED_GROUP_MEMBERS = {
    'G0': {'Q01', 'Q02', 'Q03', 'Q04', 'Q06'},
    'G1': {'Q07', 'Q11', 'Q12', 'Q13', 'Q14', 'Q15'},
    'G2': {'Q05', 'Q08', 'Q09', 'Q10'},
}

# Outcome for one non-PASS status in an otherwise all-PASS mapping, written
# from the decision-priority table rather than derived from module constants.
SINGLE_ITEM_OUTCOMES = {
    'G0': {
        'PASS': ('QUALIFIED', 'ELIGIBLE'),
        'FAIL': ('UNQUALIFIED', 'EXCLUDED'),
        'UNKNOWN': ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED'),
        'NOT_APPLICABLE': ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED'),
    },
    'G1': {
        'PASS': ('QUALIFIED', 'ELIGIBLE'),
        'FAIL': ('QUALIFIED', 'EXCLUDED'),
        'UNKNOWN': ('QUALIFIED', 'REVIEW_REQUIRED'),
        'NOT_APPLICABLE': ('QUALIFIED', 'REVIEW_REQUIRED'),
    },
    'G2': {
        'PASS': ('QUALIFIED', 'ELIGIBLE'),
        'FAIL': ('LIMITED', 'REVIEW_REQUIRED'),
        'UNKNOWN': ('LIMITED', 'REVIEW_REQUIRED'),
        'NOT_APPLICABLE': ('QUALIFIED', 'ELIGIBLE'),
    },
}


def all_pass():
    return {item: 'PASS' for item in ALL_ITEMS}


class GroupTableTests(unittest.TestCase):
    def test_groups_partition_the_fifteen_items(self):
        self.assertEqual(set(ALL), set(ALL_ITEMS))
        for name, group in (('G0', G0), ('G1', G1), ('G2', G2)):
            with self.subTest(group=name):
                self.assertEqual(set(group), EXPECTED_GROUP_MEMBERS[name])
        self.assertEqual(set(G0) & set(G1), set())
        self.assertEqual(set(G0) & set(G2), set())
        self.assertEqual(set(G1) & set(G2), set())
        self.assertEqual(set(G0) | set(G1) | set(G2), set(ALL_ITEMS))
        self.assertEqual(set(VALID), set(STATUSES))


class EvaluateTests(unittest.TestCase):
    def test_all_pass_is_qualified_and_eligible(self):
        self.assertEqual(evaluate(all_pass()), ('QUALIFIED', 'ELIGIBLE'))

    def test_plan_minimal_example_sequence(self):
        items = all_pass()
        self.assertEqual(evaluate(items), ('QUALIFIED', 'ELIGIBLE'))
        items['Q02'] = 'UNKNOWN'
        self.assertEqual(evaluate(items),
                         ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED'))
        items['Q12'] = 'FAIL'
        self.assertEqual(evaluate(items, conflict=True),
                         ('INSUFFICIENT_EVIDENCE', 'EXCLUDED'))
        self.assertEqual(evaluate(items, conflict=True)[1], 'EXCLUDED')

    def test_single_item_status_table(self):
        for item in ALL_ITEMS:
            group = EXPECTED_GROUPS[item]
            for status in STATUSES:
                with self.subTest(item=item, status=status):
                    items = all_pass()
                    items[item] = status
                    self.assertEqual(evaluate(items),
                                     SINGLE_ITEM_OUTCOMES[group][status])

    def test_priority_cross_table(self):
        cases = (
            ('g0 failure outranks trust unknown',
             {'Q01': 'FAIL', 'Q07': 'UNKNOWN'}, False,
             ('UNQUALIFIED', 'EXCLUDED')),
            ('g0 failure outranks trust failure and conflict',
             {'Q01': 'FAIL', 'Q07': 'FAIL', 'Q12': 'UNKNOWN',
              'Q08': 'FAIL'}, True,
             ('UNQUALIFIED', 'EXCLUDED')),
            ('g0 failure plus g0 unknown stays unqualified',
             {'Q01': 'FAIL', 'Q03': 'UNKNOWN'}, False,
             ('UNQUALIFIED', 'EXCLUDED')),
            ('trust failure excludes despite g0 unknown',
             {'Q02': 'UNKNOWN', 'Q07': 'FAIL'}, False,
             ('INSUFFICIENT_EVIDENCE', 'EXCLUDED')),
            ('trust failure excludes despite g0 not applicable',
             {'Q04': 'NOT_APPLICABLE', 'Q12': 'FAIL'}, False,
             ('INSUFFICIENT_EVIDENCE', 'EXCLUDED')),
            ('trust failure excludes a limited profile',
             {'Q08': 'FAIL', 'Q13': 'FAIL'}, False,
             ('LIMITED', 'EXCLUDED')),
            ('trust failure wins over conflict',
             {'Q07': 'FAIL'}, True,
             ('QUALIFIED', 'EXCLUDED')),
            ('g0 unknown plus g2 failure stays insufficient',
             {'Q02': 'UNKNOWN', 'Q08': 'FAIL'}, False,
             ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED')),
            ('g0 unknown plus conflict stays insufficient',
             {'Q03': 'UNKNOWN'}, True,
             ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED')),
            ('g0 not applicable plus g1 unknown stays insufficient',
             {'Q06': 'NOT_APPLICABLE', 'Q14': 'UNKNOWN'}, False,
             ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED')),
            ('g2 failure limits a passing engineering profile',
             {'Q08': 'FAIL'}, False,
             ('LIMITED', 'REVIEW_REQUIRED')),
            ('g2 unknown limits a passing engineering profile',
             {'Q09': 'UNKNOWN'}, False,
             ('LIMITED', 'REVIEW_REQUIRED')),
            ('g2 limitation plus trust unknown needs review',
             {'Q08': 'FAIL', 'Q07': 'UNKNOWN'}, False,
             ('LIMITED', 'REVIEW_REQUIRED')),
            ('g2 limitation plus conflict needs review',
             {'Q10': 'FAIL'}, True,
             ('LIMITED', 'REVIEW_REQUIRED')),
            ('justified g2 not applicable is not a limitation',
             {'Q05': 'NOT_APPLICABLE', 'Q08': 'NOT_APPLICABLE',
              'Q09': 'NOT_APPLICABLE', 'Q10': 'NOT_APPLICABLE'}, False,
             ('QUALIFIED', 'ELIGIBLE')),
            ('g2 not applicable plus trust unknown needs review',
             {'Q05': 'NOT_APPLICABLE', 'Q12': 'UNKNOWN'}, False,
             ('QUALIFIED', 'REVIEW_REQUIRED')),
            ('trust not applicable needs review',
             {'Q07': 'NOT_APPLICABLE'}, False,
             ('QUALIFIED', 'REVIEW_REQUIRED')),
            ('trust unknown plus conflict stays review',
             {'Q12': 'UNKNOWN'}, True,
             ('QUALIFIED', 'REVIEW_REQUIRED')),
            ('all pass with conflict needs review',
             {}, True,
             ('QUALIFIED', 'REVIEW_REQUIRED')),
            ('all pass without conflict is eligible',
             {}, False,
             ('QUALIFIED', 'ELIGIBLE')),
        )
        for label, overrides, conflict, expected in cases:
            with self.subTest(label=label):
                items = all_pass()
                items.update(overrides)
                self.assertEqual(evaluate(items, conflict=conflict), expected)

    def test_conflict_defaults_to_false_and_is_keyword_only(self):
        self.assertEqual(evaluate(all_pass()), ('QUALIFIED', 'ELIGIBLE'))
        self.assertEqual(evaluate(all_pass(), conflict=True),
                         ('QUALIFIED', 'REVIEW_REQUIRED'))
        with self.assertRaises(TypeError):
            evaluate(all_pass(), True)

    def test_invalid_items_raise_value_error(self):
        missing = all_pass()
        missing.pop('Q15')
        extra = all_pass()
        extra['Q16'] = 'PASS'
        unknown = all_pass()
        unknown['Q01'] = 'DONE'
        lowercase = all_pass()
        lowercase['Q01'] = 'pass'
        none_status = all_pass()
        none_status['Q01'] = None
        wrong_type = all_pass()
        wrong_type['Q01'] = 1
        unhashable = all_pass()
        unhashable['Q01'] = ['PASS']
        cases = (
            ('empty mapping', {}),
            ('missing item', missing),
            ('extra item', extra),
            ('unknown status', unknown),
            ('lowercase status', lowercase),
            ('none status', none_status),
            ('non-string status', wrong_type),
            ('unhashable status', unhashable),
            ('sequence instead of mapping', list(ALL_ITEMS)),
            ('none instead of mapping', None),
        )
        for label, items in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValueError) as caught:
                    evaluate(items)
                self.assertEqual(str(caught.exception),
                                 'invalid quality items')

    def test_evaluation_is_deterministic_and_does_not_mutate_input(self):
        items = all_pass()
        items['Q02'] = 'UNKNOWN'
        items['Q08'] = 'UNKNOWN'
        before = dict(items)
        reordered = {item: items[item] for item in reversed(ALL_ITEMS)}
        result = evaluate(items)
        self.assertIsInstance(result, tuple)
        self.assertEqual(result, ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED'))
        self.assertEqual(evaluate(reordered), result)
        self.assertEqual(evaluate(items), result)
        self.assertEqual(items, before)


class ReasonCodeTests(unittest.TestCase):
    def test_single_item_reason_table(self):
        for item in ALL_ITEMS:
            group = EXPECTED_GROUPS[item]
            for status in STATUSES:
                with self.subTest(item=item, status=status):
                    items = all_pass()
                    items[item] = status
                    if status == 'PASS' or (
                            group == 'G2' and status == 'NOT_APPLICABLE'):
                        expected = ()
                    else:
                        expected = (f'{item}_{status}',)
                    self.assertEqual(reason_codes(items), expected)

    def test_conflict_is_a_reason_even_when_every_item_passes(self):
        self.assertEqual(reason_codes(all_pass()), ())
        self.assertEqual(reason_codes(all_pass(), conflict=True),
                         ('QUALITY_CONFLICT',))
        items = all_pass()
        for item in ('Q05', 'Q08', 'Q09', 'Q10'):
            items[item] = 'NOT_APPLICABLE'
        self.assertEqual(reason_codes(items, conflict=True),
                         ('QUALITY_CONFLICT',))

    def test_every_problem_is_collected_in_item_number_order(self):
        items = all_pass()
        items.update({
            'Q01': 'FAIL',
            'Q02': 'UNKNOWN',
            'Q03': 'FAIL',
            'Q04': 'NOT_APPLICABLE',
            'Q05': 'FAIL',
            'Q07': 'UNKNOWN',
            'Q08': 'FAIL',
            'Q09': 'UNKNOWN',
            'Q10': 'NOT_APPLICABLE',
            'Q11': 'FAIL',
            'Q12': 'NOT_APPLICABLE',
            'Q13': 'UNKNOWN',
            'Q14': 'FAIL',
            'Q15': 'NOT_APPLICABLE',
        })
        expected = (
            'Q01_FAIL',
            'Q02_UNKNOWN',
            'Q03_FAIL',
            'Q04_NOT_APPLICABLE',
            'Q05_FAIL',
            'Q07_UNKNOWN',
            'Q08_FAIL',
            'Q09_UNKNOWN',
            'Q11_FAIL',
            'Q12_NOT_APPLICABLE',
            'Q13_UNKNOWN',
            'Q14_FAIL',
            'Q15_NOT_APPLICABLE',
            'QUALITY_CONFLICT',
        )
        self.assertEqual(reason_codes(items), expected[:-1])
        self.assertEqual(reason_codes(items, conflict=True), expected)
        self.assertEqual(evaluate(items, conflict=True),
                         ('UNQUALIFIED', 'EXCLUDED'))

    def test_hard_exclusion_keeps_every_group_failure_and_conflict(self):
        items = all_pass()
        items.update({'Q01': 'FAIL', 'Q07': 'FAIL', 'Q08': 'UNKNOWN'})
        self.assertEqual(evaluate(items, conflict=True),
                         ('UNQUALIFIED', 'EXCLUDED'))
        self.assertEqual(reason_codes(items, conflict=True),
                         ('Q01_FAIL', 'Q07_FAIL', 'Q08_UNKNOWN',
                          'QUALITY_CONFLICT'))

    def test_every_failing_engineering_item_is_reported(self):
        items = all_pass()
        for item in ('Q01', 'Q02', 'Q03', 'Q04', 'Q06'):
            items[item] = 'FAIL'
        self.assertEqual(evaluate(items, conflict=True),
                         ('UNQUALIFIED', 'EXCLUDED'))
        self.assertEqual(reason_codes(items, conflict=True),
                         ('Q01_FAIL', 'Q02_FAIL', 'Q03_FAIL', 'Q04_FAIL',
                          'Q06_FAIL', 'QUALITY_CONFLICT'))

    def test_reason_codes_validate_input_like_evaluate(self):
        missing = all_pass()
        missing.pop('Q15')
        unknown = all_pass()
        unknown['Q01'] = 'DONE'
        unhashable = all_pass()
        unhashable['Q01'] = ['PASS']
        for items in ({}, missing, unknown, unhashable, None, list(ALL_ITEMS)):
            with self.subTest(items=items):
                with self.assertRaises(ValueError) as caught:
                    reason_codes(items)
                self.assertEqual(str(caught.exception),
                                 'invalid quality items')
        with self.assertRaises(TypeError):
            reason_codes(all_pass(), False)

    def test_reason_codes_do_not_mutate_input_and_are_deterministic(self):
        items = all_pass()
        items['Q02'] = 'FAIL'
        items['Q11'] = 'UNKNOWN'
        before = dict(items)
        reordered = {item: items[item] for item in reversed(ALL_ITEMS)}
        first = reason_codes(items, conflict=True)
        self.assertIsInstance(first, tuple)
        self.assertEqual(first, ('Q02_FAIL', 'Q11_UNKNOWN',
                                 'QUALITY_CONFLICT'))
        self.assertEqual(reason_codes(reordered, conflict=True), first)
        self.assertEqual(reason_codes(items, conflict=True), first)
        self.assertEqual(reason_codes(items), ('Q02_FAIL', 'Q11_UNKNOWN'))
        self.assertEqual(items, before)


if __name__ == '__main__':
    unittest.main()

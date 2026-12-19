import unittest

from records import register, restore


class RegisterTests(unittest.TestCase):
    def test_contract(self):
        rows = register([('sec-1', 'A'), ('sec-2', 'A'), ('sec-3', 'B')])
        self.assertEqual([r['duplicate_of'] for r in rows], [None, 'FIND-001', None])
        self.assertEqual(rows[1]['source_ref'], 'sec-2')

    def test_rejects_non_string_empty_and_whitespace_claims(self):
        for bad in (None, 7, ['A'], '', '   ', '\n\t'):
            with self.subTest(text=bad):
                with self.assertRaises(ValueError):
                    register([('sec-1', bad)])

    def test_ids_follow_source_order_and_point_to_first_master(self):
        rows = register([('sec-1', 'B'), ('sec-2', 'A'), ('sec-3', 'A'),
                         ('sec-4', 'C'), ('sec-5', 'A')])
        self.assertEqual(
            [r['id'] for r in rows],
            ['FIND-001', 'FIND-002', 'FIND-003', 'FIND-004', 'FIND-005'],
        )
        self.assertEqual(
            [r['duplicate_of'] for r in rows],
            [None, None, 'FIND-002', None, 'FIND-002'],
        )

    def test_duplicate_keeps_own_reference_and_exact_original_text(self):
        claim = '  Null dereference in parse()\n'
        rows = register([('sec-1', claim), ('sec-2', claim)])
        self.assertEqual(rows[1]['id'], 'FIND-002')
        self.assertEqual(rows[1]['duplicate_of'], 'FIND-001')
        self.assertEqual(rows[1]['source_ref'], 'sec-2')
        self.assertEqual(rows[1]['original_text'], claim)
        self.assertEqual(rows[0]['original_text'], claim)

    def test_does_not_normalize_text_for_deduplication(self):
        rows = register([('sec-1', 'A'), ('sec-2', ' A'), ('sec-3', 'A ')])
        self.assertEqual([r['duplicate_of'] for r in rows], [None, None, None])
        self.assertEqual([r['original_text'] for r in rows], ['A', ' A', 'A '])

    def test_contextual_claims_are_not_auto_merged(self):
        cases = {
            'different context': [
                {'source_ref': 'sec-1', 'text': 'A', 'context': 'caller alpha'},
                {'source_ref': 'sec-2', 'text': 'A', 'context': 'caller beta'},
            ],
            'different position': [
                {'source_ref': 'sec-1', 'text': 'A', 'position': 'src/a.c:10'},
                {'source_ref': 'sec-2', 'text': 'A', 'position': 'src/a.c:20'},
            ],
            'same position different type': [
                {'source_ref': 'sec-1', 'text': 'A', 'position': 'src/a.c:10',
                 'type': 'CWE-787'},
                {'source_ref': 'sec-2', 'text': 'A', 'position': 'src/a.c:10',
                 'type': 'CWE-416'},
            ],
            'uncertain context': [
                {'source_ref': 'sec-1', 'text': 'A', 'context': None},
                {'source_ref': 'sec-2', 'text': 'A', 'context': 'caller beta'},
            ],
            'identical explicit context': [
                {'source_ref': 'sec-1', 'text': 'A', 'context': 'caller alpha',
                 'position': 'src/a.c:10', 'type': 'CWE-787'},
                {'source_ref': 'sec-2', 'text': 'A', 'context': 'caller alpha',
                 'position': 'src/a.c:10', 'type': 'CWE-787'},
            ],
        }
        for label, claims in cases.items():
            with self.subTest(case=label):
                rows = register(claims)
                self.assertEqual([r['duplicate_of'] for r in rows], [None, None])

    def test_mapping_claim_keeps_extra_fields_and_self_contained_form_merges(self):
        rows = register([
            {'source_ref': 'sec-1', 'text': 'A'},
            ('sec-2', 'A'),
            {'source_ref': 'sec-3', 'text': 'A', 'context': 'alpha'},
            ('sec-4', 'A'),
            {'source_ref': 'sec-5', 'text': 'B', 'type': 'CWE-787',
             'position': ['src/a.c', 10]},
        ])
        self.assertEqual(
            [r['duplicate_of'] for r in rows],
            [None, 'FIND-001', None, 'FIND-001', None],
        )
        self.assertEqual(rows[2]['context'], 'alpha')
        self.assertEqual(rows[4]['type'], 'CWE-787')
        self.assertEqual(rows[4]['position'], ['src/a.c', 10])
        self.assertEqual(rows[4]['original_text'], 'B')
        self.assertNotIn('text', rows[4])

    def test_rejects_malformed_claim_shapes(self):
        bad_items = [
            None,
            'AB',
            ('sec-1',),
            ('sec-1', 'A', 'extra'),
            {},
            {'source_ref': 'sec-1'},
            {'text': 'A'},
            {'source_ref': 'sec-1', 'text': 'A', 'id': 'FIND-999'},
            {'source_ref': 'sec-1', 'text': 'A', 'duplicate_of': 'FIND-001'},
            {'source_ref': 'sec-1', 'text': 'A', 'original_text': 'B'},
        ]
        for item in bad_items:
            with self.subTest(item=item):
                with self.assertRaises(ValueError):
                    register([item])


class RestoreTests(unittest.TestCase):
    def test_restore_preserves_saved_ids_after_filtering_and_reordering(self):
        rows = register([('sec-1', 'A'), ('sec-2', 'A'), ('sec-3', 'B')])
        restored = restore([rows[2], rows[1]])
        self.assertEqual([r['id'] for r in restored], ['FIND-003', 'FIND-002'])
        self.assertEqual([r['duplicate_of'] for r in restored],
                         [None, 'FIND-001'])
        self.assertEqual(restored[1]['source_ref'], 'sec-2')
        self.assertEqual(restored[1]['original_text'], 'A')
        self.assertEqual(restore([]), [])

    def test_restore_preserves_unknown_fields_without_aliasing(self):
        rows = register([{'source_ref': 'sec-1', 'text': 'A',
                          'context': {'arch': 'x86'}, 'cwe': 'CWE-787'}])
        rows[0]['tags'] = ['x']
        restored = restore(rows)
        self.assertEqual(restored, rows)
        restored[0]['context']['arch'] = 'arm'
        restored[0]['tags'].append('y')
        self.assertEqual(rows[0]['context']['arch'], 'x86')
        self.assertEqual(rows[0]['tags'], ['x'])

    def test_restore_rejects_missing_or_duplicate_ids(self):
        for rows in (
            [{'source_ref': 'sec-1', 'original_text': 'A'}],
            [{'id': ''}],
            [{'id': '   '}],
            [{'id': 'FIND-001'}, {'id': 'FIND-001'}],
        ):
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    restore(rows)


if __name__ == '__main__':
    unittest.main()

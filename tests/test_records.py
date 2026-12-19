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

    def test_rejects_invalid_source_refs(self):
        for bad in (None, '', '   ', '\n\t', 7, True, ['sec-1'], b'sec-1'):
            for item in ((bad, 'A'), {'source_ref': bad, 'text': 'A'}):
                with self.subTest(item=item):
                    with self.assertRaises(ValueError):
                        register([item])

    def test_preserves_exact_nonblank_source_ref(self):
        for ref in ('  sec-1  ', '\tsec-1\n', 'sec-1'):
            with self.subTest(ref=ref):
                rows = register([(ref, 'A'),
                                 {'source_ref': ref, 'text': 'A'}])
                self.assertEqual(rows[0]['source_ref'], ref)
                self.assertEqual(rows[1]['source_ref'], ref)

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

    def test_context_claims_merge_with_same_exact_text_and_identity(self):
        rows = register([
            {'source_ref': 'sec-1', 'text': 'A', 'note': 'first',
             'identity': {'type': 'CWE-787', 'rule': 'bounds',
                          'locations': ['src/a.c:10']}},
            {'source_ref': 'sec-2', 'text': 'A', 'note': 'second',
             'identity': {'locations': ['src/a.c:10'], 'rule': 'bounds',
                          'type': 'CWE-787'}},
        ])
        self.assertEqual([r['duplicate_of'] for r in rows],
                         [None, 'FIND-001'])
        self.assertEqual(rows[1]['id'], 'FIND-002')
        self.assertEqual(rows[1]['source_ref'], 'sec-2')
        self.assertEqual(rows[1]['original_text'], 'A')
        self.assertEqual(rows[1]['note'], 'second')

    def test_context_claims_with_different_identity_do_not_merge(self):
        base = {'type': 'CWE-787', 'rule': 'bounds',
                'locations': ['src/a.c:10']}
        cases = {
            'type': {**base, 'type': 'CWE-416'},
            'rule': {**base, 'rule': 'use-after-free'},
            'location': {**base, 'locations': ['src/a.c:20']},
            'additional location': {
                **base, 'locations': ['src/a.c:10', 'src/b.c:20']},
        }
        for label, other_identity in cases.items():
            with self.subTest(case=label):
                rows = register([
                    {'source_ref': 'sec-1', 'text': 'A', 'identity': base},
                    {'source_ref': 'sec-2', 'text': 'A',
                     'identity': other_identity},
                ])
                self.assertEqual([r['duplicate_of'] for r in rows],
                                 [None, None])

    def test_rejects_null_empty_and_non_mapping_identity(self):
        for identity in (None, [], 'CWE-787', 7, {}):
            with self.subTest(identity=identity):
                with self.assertRaises(ValueError):
                    register([{'source_ref': 'sec-1', 'text': 'A',
                               'identity': identity}])

    def test_rejects_identity_with_non_json_safe_values(self):
        circular = {}
        circular['self'] = circular
        bad_identities = [
            {'type': float('nan')},
            {'locations': [{'line': float('inf')}]},
            {'type': float('-inf')},
            {'type': object()},
            {'type': {1, 2}},
            {'type': b'CWE-787'},
            {'type': {1: 'CWE-787'}},
            {'locations': [{1: 'src/a.c'}]},
            circular,
        ]
        for identity in bad_identities:
            with self.subTest(identity=repr(identity)):
                with self.assertRaises(ValueError):
                    register([{'source_ref': 'sec-1', 'text': 'A',
                               'identity': identity}])

    def test_context_claims_require_exact_text(self):
        identity = {'type': 'CWE-787', 'rule': 'bounds',
                    'locations': ['src/a.c:10']}
        rows = register([
            {'source_ref': 'sec-1', 'text': 'A', 'identity': identity},
            {'source_ref': 'sec-2', 'text': 'A ', 'identity': identity},
        ])
        self.assertEqual([r['duplicate_of'] for r in rows], [None, None])

    def test_contextual_claims_without_identity_never_merge(self):
        rows = register([
            ('sec-1', 'A'),
            {'source_ref': 'sec-2', 'text': 'A', 'type': 'CWE-787',
             'location': 'src/a.c:10'},
            {'source_ref': 'sec-3', 'text': 'A', 'type': 'CWE-787',
             'location': 'src/a.c:10'},
            {'source_ref': 'sec-4', 'text': 'A',
             'identity': {'type': 'CWE-787', 'rule': 'bounds',
                          'locations': ['src/a.c:10']}},
        ])
        self.assertEqual([r['duplicate_of'] for r in rows],
                         [None, None, None, None])

    def test_register_deep_copies_identity_and_metadata_for_each_record(self):
        identity = {'type': 'CWE-787', 'rule': 'bounds',
                    'locations': [{'file': 'src/a.c', 'line': 10}]}
        metadata = {'notes': ['alpha'], 'evidence': {'frames': [1, 2]}}
        first = {'source_ref': 'sec-1', 'text': 'A',
                 'identity': identity, **metadata}
        second = {'source_ref': 'sec-2', 'text': 'A',
                  'identity': identity, **metadata}
        rows = register([first, second])
        self.assertEqual([r['duplicate_of'] for r in rows],
                         [None, 'FIND-001'])
        self.assertEqual(rows[0]['identity'], identity)
        rows[0]['identity']['locations'][0]['line'] = 20
        rows[0]['identity']['locations'].append(
            {'file': 'src/b.c', 'line': 30})
        rows[0]['notes'].append('changed')
        rows[0]['evidence']['frames'].append(3)
        self.assertEqual(identity, {
            'type': 'CWE-787', 'rule': 'bounds',
            'locations': [{'file': 'src/a.c', 'line': 10}]})
        self.assertEqual(metadata, {
            'notes': ['alpha'], 'evidence': {'frames': [1, 2]}})
        self.assertEqual(rows[1]['identity'], {
            'type': 'CWE-787', 'rule': 'bounds',
            'locations': [{'file': 'src/a.c', 'line': 10}]})
        self.assertEqual(rows[1]['notes'], ['alpha'])
        self.assertEqual(rows[1]['evidence'], {'frames': [1, 2]})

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

import html
import json
import re
import shutil
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from types import MappingProxyType

import report as report_module
from observations import assess
from records import register
from report import render
from test_crash_stack import valid_case as crash_stack_valid_case
from test_crash_stack import valid_v2_case as crash_stack_v2_case
from verdict import decide, resolve_assessment


SCRIPT_START = '<script type="application/json" data-rows>'


def embedded_payload(document):
    start = document.index(SCRIPT_START) + len(SCRIPT_START)
    end = document.index('</script>', start)
    return json.loads(document[start:end])


def html_record_cells(document, record_id):
    start = document.index(f'<tr><td>{record_id}</td>')
    row = document[start + len('<tr>'):].split('</tr>', 1)[0]
    return [html.unescape(cell.split('</td>', 1)[0])
            for cell in row.split('<td>')[1:]]


def js_script(document):
    start = document.index('<script id="report-app">')
    start += len('<script id="report-app">')
    return document[start:document.index('</script>', start)]


class ReportContractTests(unittest.TestCase):
    def test_contract(self):
        out = render([{'id': 'FIND-001',
                       'title': '<script>alert(1)</script>'}])
        self.assertEqual(set(out), {'json', 'md', 'html'})
        self.assertNotIn('<script>', out['html'])
        self.assertNotIn('<script>', out['md'])

    def test_json_payload_is_summary_and_canonical_rows(self):
        rows = [
            {'id': 'FIND-001', 'title': 'A',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'A copy',
             'duplicate_of': 'FIND-001', 'final_verdict': 'FALSE_POSITIVE',
             'confirmation_type': 'STATIC_ONLY'},
            {'id': 'FIND-003', 'title': 'B',
             'final_verdict': 'REVIEW', 'confirmation_type': 'STATIC_ONLY'},
        ]
        out = render(rows)
        payload = json.loads(out['json'])
        self.assertIsInstance(payload, dict)
        self.assertEqual(set(payload), {'summary', 'rows'})
        self.assertEqual(payload['rows'], rows)
        self.assertEqual(payload['summary'], {
            'total_records': 3,
            'unique_primaries': 2,
            'duplicates': 1,
            'incomplete': 1,
            'verdict_distribution': {
                'CONFIRMED': 1,
                'LIKELY_TRUE': 0,
                'INCONCLUSIVE': 0,
                'LIKELY_FALSE': 0,
                'FALSE_POSITIVE': 0,
            },
            'confirmation_types': {
                'STATIC_ONLY': 1,
                'DYNAMIC_ONLY': 0,
                'BOTH': 1,
                'NONE': 0,
            },
        })


class ReportValidationTests(unittest.TestCase):
    def test_rejects_non_list_rows(self):
        row = {'id': 'FIND-001', 'title': 'A'}
        for bad in (None, {}, (row,), 'rows', 7, iter([row])):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaisesRegex(ValueError, 'rows must be a list'):
                    render(bad)

    def test_rejects_malformed_rows_with_their_row_number(self):
        cases = [
            ([None], 0),
            ([[]], 0),
            (['row'], 0),
            ([{}], 0),
            ([{'id': 'FIND-001'}], 0),
            ([{'title': 'A'}], 0),
            ([{'id': '', 'title': 'A'}], 0),
            ([{'id': '   ', 'title': 'A'}], 0),
            ([{'id': 7, 'title': 'A'}], 0),
            ([{'id': 'FIND-001', 'title': ''}], 0),
            ([{'id': 'FIND-001', 'title': '  '}], 0),
            ([{'id': 'FIND-001', 'title': 7}], 0),
            ([{'id': 'FIND-001', 'title': 'A'},
              {'id': 'FIND-001', 'title': 'B'}], 1),
            ([{'id': 'FIND-001', 'title': 'A'},
              {'id': 'FIND-002', 'title': 'B'}, None], 2),
        ]
        for rows, index in cases:
            with self.subTest(rows=rows):
                with self.assertRaisesRegex(ValueError,
                                            f'row {index}'):
                    render(rows)

    def test_rejects_bad_duplicate_references(self):
        for value in (7, True, '', '   ', [], {}):
            rows = [
                {'id': 'FIND-001', 'title': 'A'},
                {'id': 'FIND-002', 'title': 'B', 'duplicate_of': value},
            ]
            with self.subTest(duplicate_of=value):
                with self.assertRaisesRegex(ValueError, 'row 1'):
                    render(rows)
        with self.assertRaisesRegex(ValueError, 'row 0'):
            render([{'id': 'FIND-001', 'title': 'A',
                     'duplicate_of': 'FIND-001'}])

    def test_rejects_dangling_duplicate_reference_with_row_index(self):
        rows = [
            {'id': 'FIND-001', 'title': 'A'},
            {'id': 'FIND-002', 'title': 'copy',
             'duplicate_of': 'FIND-999'},
        ]
        with self.assertRaisesRegex(ValueError, 'row 1'):
            render(rows)

    def test_rejects_mutual_duplicate_cycle_with_row_indices(self):
        rows = [
            {'id': 'FIND-001', 'title': 'A',
             'duplicate_of': 'FIND-002'},
            {'id': 'FIND-002', 'title': 'B',
             'duplicate_of': 'FIND-001'},
        ]
        with self.assertRaises(ValueError) as caught:
            render(rows)
        message = str(caught.exception)
        self.assertIn('row 0', message)
        self.assertIn('row 1', message)

    def test_rejects_duplicate_to_duplicate_chains_with_row_index(self):
        rows = [
            {'id': 'FIND-001', 'title': 'A'},
            {'id': 'FIND-002', 'title': 'copy',
             'duplicate_of': 'FIND-001'},
            {'id': 'FIND-003', 'title': 'copy of copy',
             'duplicate_of': 'FIND-002'},
        ]
        with self.assertRaisesRegex(ValueError, 'row 2'):
            render(rows)

    def test_rejects_filtered_rows_whose_primary_is_absent(self):
        with self.assertRaisesRegex(ValueError, 'row 0'):
            render([{'id': 'FIND-002', 'title': 'filtered copy',
                     'duplicate_of': 'FIND-001'}])

    def test_accepts_single_level_duplicates_resolved_after_collecting_ids(self):
        rows = [
            {'id': 'FIND-002', 'title': 'copy B',
             'duplicate_of': 'FIND-001',
             'final_verdict': 'FALSE_POSITIVE'},
            {'id': 'FIND-001', 'title': 'A',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-003', 'title': 'copy C',
             'duplicate_of': 'FIND-001'},
            {'id': 'FIND-004', 'title': 'D'},
        ]
        payload = json.loads(render(rows)['json'])
        self.assertEqual(payload['rows'], rows)
        self.assertEqual(payload['summary']['total_records'], 4)
        self.assertEqual(payload['summary']['unique_primaries'], 2)
        self.assertEqual(payload['summary']['duplicates'], 2)
        self.assertEqual(payload['summary']['incomplete'], 1)
        self.assertEqual(
            payload['summary']['verdict_distribution']['CONFIRMED'], 1)
        self.assertEqual(payload['summary']['confirmation_types']['BOTH'], 1)

    def test_rejects_non_json_safe_nested_data(self):
        extras = (
            {'bad': {1: 'int key'}},
            {'bad': float('nan')},
            {'bad': float('inf')},
            {'bad': -float('inf')},
            {'bad': object()},
            {'bad': {1, 2}},
            {'bad': b'bytes'},
            {'bad': complex(1, 2)},
        )
        for extra in extras:
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(ValueError, 'row 0'):
                    render([{'id': 'FIND-001', 'title': 'A', **extra}])

    def test_rejects_circular_nested_data(self):
        cycle_mapping = {}
        cycle_mapping['self'] = cycle_mapping
        cycle_list = []
        cycle_list.append(cycle_list)
        for extra in (cycle_mapping, cycle_list):
            with self.subTest(kind=type(extra).__name__):
                with self.assertRaisesRegex(ValueError, 'row 0'):
                    render([{'id': 'FIND-001', 'title': 'A',
                             'extra': extra}])

    def test_rejects_extreme_nesting_with_row_index(self):
        deep_list = 'leaf'
        for _ in range(2000):
            deep_list = [deep_list]
        with self.assertRaisesRegex(ValueError, 'row 0.*nesting'):
            render([{'id': 'FIND-001', 'title': 'A',
                     'extra': deep_list}])

        deep_mapping = 'leaf'
        for _ in range(2000):
            deep_mapping = {'next': deep_mapping}
        with self.assertRaisesRegex(ValueError, 'row 0.*nesting'):
            render([{'id': 'FIND-001', 'title': 'A',
                     'extra': deep_mapping}])

    def test_rejects_lone_surrogates_with_row_index(self):
        primary = {'id': 'FIND-001', 'title': 'A'}
        cases = [
            {'id': 'FIND-002', 'title': 'bad \ud800'},
            {'id': 'FIND-002', 'title': 'B', 'meta': '\udfff'},
            {'id': 'FIND-002', 'title': 'B',
             'meta': {'bad\ud800': 'value'}},
        ]
        for bad_row in cases:
            with self.subTest(bad_row=bad_row):
                with self.assertRaisesRegex(ValueError, 'row 1'):
                    render([primary, bad_row])

    @unittest.skipUnless(hasattr(sys, 'set_int_max_str_digits'),
                         'requires Python integer string digit limit')
    def test_json_serialization_failure_reports_row_index(self):
        previous = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(640)
            huge = 10 ** 1000
            rows = [
                {'id': 'FIND-001', 'title': 'A'},
                {'id': 'FIND-002', 'title': 'B', 'huge': huge},
            ]
            with self.assertRaisesRegex(ValueError, 'row 1'):
                render(rows)
        finally:
            sys.set_int_max_str_digits(previous)

    def test_accepts_mapping_records_and_normalizes_tuples(self):
        row = {'id': 'FIND-001', 'title': 'A',
               'extra': {'items': (1, 2)}}
        out = render([MappingProxyType(row)])
        payload = json.loads(out['json'])
        self.assertEqual(payload['rows'], [{
            'id': 'FIND-001', 'title': 'A',
            'extra': {'items': [1, 2]},
        }])


class ReportSummaryTests(unittest.TestCase):
    def test_empty_rows_have_zero_counts(self):
        payload = json.loads(render([])['json'])
        self.assertEqual(payload['rows'], [])
        self.assertEqual(payload['summary'], {
            'total_records': 0,
            'unique_primaries': 0,
            'duplicates': 0,
            'incomplete': 0,
            'verdict_distribution': {
                'CONFIRMED': 0,
                'LIKELY_TRUE': 0,
                'INCONCLUSIVE': 0,
                'LIKELY_FALSE': 0,
                'FALSE_POSITIVE': 0,
            },
            'confirmation_types': {
                'STATIC_ONLY': 0,
                'DYNAMIC_ONLY': 0,
                'BOTH': 0,
                'NONE': 0,
            },
        })

    def test_all_five_verdict_categories_are_counted(self):
        verdicts = ['CONFIRMED', 'LIKELY_TRUE', 'INCONCLUSIVE',
                    'LIKELY_FALSE', 'FALSE_POSITIVE']
        rows = [
            {'id': f'FIND-{index:03d}', 'title': verdict,
             'final_verdict': verdict}
            for index, verdict in enumerate(verdicts, 1)
        ]
        summary = json.loads(render(rows)['json'])['summary']
        self.assertEqual(set(summary['verdict_distribution']), set(verdicts))
        self.assertEqual(summary['verdict_distribution'],
                         {verdict: 1 for verdict in verdicts})
        self.assertEqual(summary['incomplete'], 0)

    def test_missing_and_invalid_verdicts_are_incomplete_only(self):
        rows = [
            {'id': 'FIND-001', 'title': 'missing'},
            {'id': 'FIND-002', 'title': 'none', 'final_verdict': None},
            {'id': 'FIND-003', 'title': 'empty', 'final_verdict': ''},
            {'id': 'FIND-004', 'title': 'review', 'final_verdict': 'REVIEW'},
            {'id': 'FIND-005', 'title': 'lowercase',
             'final_verdict': 'confirmed'},
            {'id': 'FIND-006', 'title': 'number', 'final_verdict': 7},
            {'id': 'FIND-007', 'title': 'list',
             'final_verdict': ['CONFIRMED']},
        ]
        summary = json.loads(render(rows)['json'])['summary']
        self.assertEqual(summary['total_records'], 7)
        self.assertEqual(summary['unique_primaries'], 7)
        self.assertEqual(summary['duplicates'], 0)
        self.assertEqual(summary['incomplete'], 7)
        self.assertEqual(sum(summary['verdict_distribution'].values()), 0)

    def test_duplicates_are_ignored_for_verdicts_and_incompleteness(self):
        rows = [
            {'id': 'FIND-001', 'title': 'primary, no verdict'},
            {'id': 'FIND-002', 'title': 'duplicate, confirmed',
             'duplicate_of': 'FIND-001', 'final_verdict': 'CONFIRMED'},
            {'id': 'FIND-003', 'title': 'duplicate, no verdict',
             'duplicate_of': 'FIND-001'},
            {'id': 'FIND-004', 'title': 'primary, likely true',
             'final_verdict': 'LIKELY_TRUE'},
        ]
        summary = json.loads(render(rows)['json'])['summary']
        self.assertEqual(summary['total_records'], 4)
        self.assertEqual(summary['unique_primaries'], 2)
        self.assertEqual(summary['duplicates'], 2)
        self.assertEqual(summary['incomplete'], 1)
        self.assertEqual(summary['verdict_distribution']['CONFIRMED'], 0)
        self.assertEqual(summary['verdict_distribution']['LIKELY_TRUE'], 1)
        self.assertEqual(
            sum(summary['verdict_distribution'].values())
            + summary['incomplete'],
            summary['unique_primaries'],
        )

    def test_confirmation_types_are_counted_separately(self):
        rows = [
            {'id': 'FIND-001', 'title': 'a',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'duplicate',
             'duplicate_of': 'FIND-001',
             'final_verdict': 'CONFIRMED',
             'confirmation_type': 'STATIC_ONLY'},
            {'id': 'FIND-003', 'title': 'b',
             'final_verdict': 'REVIEW',
             'confirmation_type': 'STATIC_ONLY'},
            {'id': 'FIND-004', 'title': 'c',
             'final_verdict': 'LIKELY_TRUE',
             'confirmation_type': 'NONE'},
            {'id': 'FIND-005', 'title': 'd',
             'final_verdict': 'INCONCLUSIVE',
             'confirmation_type': 'UNKNOWN'},
        ]
        summary = json.loads(render(rows)['json'])['summary']
        self.assertEqual(summary['confirmation_types'], {
            'STATIC_ONLY': 1,
            'DYNAMIC_ONLY': 0,
            'BOTH': 1,
            'NONE': 1,
        })
        self.assertEqual(summary['verdict_distribution']['CONFIRMED'], 1)
        self.assertEqual(summary['incomplete'], 1)

    def test_confirmation_counts_use_only_top_level_confirmation_type(self):
        rows = [
            {'id': 'FIND-001', 'title': 'null type, BOTH basis',
             'final_verdict': 'CONFIRMED', 'confirmation_type': None,
             'basis': 'BOTH'},
            {'id': 'FIND-002', 'title': 'absent type, BOTH basis',
             'final_verdict': 'LIKELY_TRUE', 'basis': 'BOTH'},
            {'id': 'FIND-003', 'title': 'top-level BOTH, NONE basis',
             'final_verdict': 'INCONCLUSIVE',
             'confirmation_type': 'BOTH', 'basis': 'NONE'},
            {'id': 'FIND-004', 'title': 'mistyped type, BOTH basis',
             'final_verdict': 'LIKELY_FALSE',
             'confirmation_type': 7, 'basis': 'BOTH'},
        ]
        out = render(rows)
        payload = json.loads(out['json'])
        self.assertEqual(payload['summary']['confirmation_types'], {
            'STATIC_ONLY': 0, 'DYNAMIC_ONLY': 0, 'BOTH': 1, 'NONE': 0,
        })
        self.assertEqual(payload['summary']['incomplete'], 0)
        self.assertIn('| INCONCLUSIVE | BOTH |', out['md'])
        self.assertIn('| CONFIRMED | missing |', out['md'])
        self.assertEqual(
            html_record_cells(out['html'], 'FIND-001')[5], 'missing')
        self.assertEqual(
            html_record_cells(out['html'], 'FIND-003')[5], 'BOTH')
        script = js_script(out['html'])
        self.assertIn('displayOrMissing(row.confirmation_type)', script)
        self.assertNotIn("confirmation_type', 'basis'", script)
        confirmation_key = re.search(
            r'function confirmationKey\(row\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        self.assertIn('confirmation_type', confirmation_key)
        self.assertNotIn('basis', confirmation_key)

    def test_chart_matches_summary_scope_and_invariants(self):
        rows = [
            {'id': 'FIND-001', 'title': 'confirmed',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'review is incomplete',
             'final_verdict': 'REVIEW'},
            {'id': 'FIND-003', 'title': 'missing verdict'},
            {'id': 'FIND-004', 'title': 'duplicate with verdict',
             'duplicate_of': 'FIND-001',
             'final_verdict': 'FALSE_POSITIVE',
             'confirmation_type': 'NONE'},
            {'id': 'FIND-005', 'title': 'duplicate without verdict',
             'duplicate_of': 'FIND-001'},
        ]
        out = render(rows)
        summary = json.loads(out['json'])['summary']
        self.assertEqual(summary['unique_primaries'], 3)
        self.assertEqual(summary['duplicates'], 2)
        self.assertEqual(summary['incomplete'], 2)
        self.assertEqual(
            sum(summary['verdict_distribution'].values())
            + summary['incomplete'], summary['unique_primaries'])
        self.assertEqual(
            summary['unique_primaries'] + summary['duplicates'],
            summary['total_records'])
        chart = re.search(
            r'<div class="chart".*?</div>', out['html'], re.DOTALL).group(0)
        counts = {}
        for label, count in re.findall(
                r'<li class="chart-row"><span class="chart-label">(.*?)'
                r'</span>.*?<span class="chart-count">(\d+)</span></li>',
                chart, re.DOTALL):
            counts[html.unescape(label)] = int(count)
        self.assertEqual(
            {label: count for label, count in counts.items()
             if label in summary['verdict_distribution']},
            summary['verdict_distribution'])
        self.assertEqual(
            counts[next(label for label in counts
                        if label.startswith('Incomplete'))],
            summary['incomplete'])
        self.assertEqual(
            counts[next(label for label in counts
                        if label.startswith('Duplicates'))],
            summary['duplicates'])
        self.assertEqual(sum(counts.values()), summary['total_records'])
        self.assertIn(
            'unique primaries (all records; unaffected by filters)',
            out['html'])
        script = js_script(out['html'])
        self.assertNotIn('chart-list', script)
        self.assertNotIn('chart-count', script)

    def test_static_and_dynamic_verdicts_never_imply_a_final_verdict(self):
        rows = [{
            'id': 'FIND-001', 'title': 'A',
            'static_verdict': 'CONFIRMED',
            'dynamic_verdict': 'REPRODUCED',
            'confidence': 'HIGH',
        }]
        payload = json.loads(render(rows)['json'])
        self.assertEqual(payload['rows'], rows)
        self.assertEqual(payload['summary']['incomplete'], 1)
        self.assertEqual(
            sum(payload['summary']['verdict_distribution'].values()), 0)

    def test_json_is_deterministic_utf8_and_input_is_not_mutated(self):
        rows = [
            {'id': 'FIND-001', 'title': '中文 & "quotes"',
             'final_verdict': 'CONFIRMED', 'meta': {'z': 1, 'a': 2}},
            {'id': 'FIND-002', 'title': '中文 copy',
             'duplicate_of': 'FIND-001', 'final_verdict': 'CONFIRMED'},
        ]
        before = deepcopy(rows)
        first = render(rows)
        second = render(rows)
        self.assertEqual(first, second)
        self.assertEqual(rows, before)
        self.assertIn('中文', first['json'])
        self.assertNotIn('\\u4e2d', first['json'])
        reordered = [
            {key: row[key] for key in reversed(list(row))}
            for row in rows
        ]
        reordered[0]['meta'] = {'a': 2, 'z': 1}
        self.assertEqual(render(reordered), first)

    def test_valid_unicode_including_line_separators_is_preserved(self):
        title = '中文 😀 \u2028 \u2029 text'
        out = render([{'id': 'FIND-001', 'title': title}])
        payload = json.loads(out['json'])
        self.assertEqual(payload['rows'][0]['title'], title)
        self.assertIn('中文', out['json'])
        self.assertIn('\u2028', out['json'])
        self.assertIn('\u2029', out['json'])
        self.assertEqual(embedded_payload(out['html']), payload)
        self.assertIn('\u2028', out['md'])
        self.assertIn('\u2029', out['md'])


class ReportTaskIntegrationTests(unittest.TestCase):
    def test_three_claims_from_registration_through_verdicts_render_consistently(self):
        records = register([
            ('sec-1', 'claim A'),
            ('sec-2', 'claim A'),
            ('sec-3', 'claim B'),
        ])
        completed_assessment = assess('COMPLETED', True, True)
        completed_verdict, completed_basis = decide(
            'CONFIRMED', completed_assessment['verdict'],
            evidence_conflict=completed_assessment['evidence_conflict'])
        review_assessment = assess('COMPLETED', True, True)
        review = resolve_assessment('LIKELY_FALSE', review_assessment)
        self.assertEqual(completed_verdict, 'CONFIRMED')
        self.assertEqual(completed_basis, 'BOTH')
        self.assertEqual(review['verdict'], 'REVIEW')
        rows = [
            {**records[0], 'title': records[0]['original_text'],
             'final_verdict': completed_verdict,
             'confirmation_type': completed_basis,
             'static_verdict': 'CONFIRMED',
             'dynamic_verdict': completed_assessment['verdict']},
            {**records[1], 'title': records[1]['original_text']},
            {**records[2], 'title': records[2]['original_text'],
             'final_verdict': review['verdict'],
             'confirmation_type': review['basis'],
             'static_verdict': 'LIKELY_FALSE',
             'dynamic_verdict': review_assessment['verdict']},
        ]
        out = render(rows)
        payload = json.loads(out['json'])
        self.assertEqual([row['id'] for row in payload['rows']],
                         ['FIND-001', 'FIND-002', 'FIND-003'])
        self.assertEqual(payload['rows'][1]['duplicate_of'], 'FIND-001')
        self.assertEqual(payload['summary'], {
            'total_records': 3,
            'unique_primaries': 2,
            'duplicates': 1,
            'incomplete': 1,
            'verdict_distribution': {
                'CONFIRMED': 1,
                'LIKELY_TRUE': 0,
                'INCONCLUSIVE': 0,
                'LIKELY_FALSE': 0,
                'FALSE_POSITIVE': 0,
            },
            'confirmation_types': {
                'STATIC_ONLY': 0,
                'DYNAMIC_ONLY': 0,
                'BOTH': 1,
                'NONE': 1,
            },
        })
        markdown = out['md']
        for line in ('- Total records: 3',
                     '- Unique primaries: 2',
                     '- Duplicates: 1',
                     '- Incomplete: 1',
                     '- CONFIRMED: 1',
                     '- BOTH: 1',
                     '- NONE: 1'):
            self.assertIn(line, markdown)
        document = out['html']
        for label, value in (('Total records', 3),
                             ('Unique primaries', 2),
                             ('Duplicates', 1),
                             ('Incomplete', 1)):
            self.assertIn(
                f'<th scope="row">{label}</th><td>{value}</td>', document)
        self.assertEqual(embedded_payload(document), payload)
        self.assertLess(markdown.index('ID: FIND-001'),
                        markdown.index('ID: FIND-002'))
        self.assertLess(markdown.index('ID: FIND-002'),
                        markdown.index('ID: FIND-003'))


class ReportRenderingTests(unittest.TestCase):
    def test_html_is_one_safe_document_with_embedded_payload(self):
        rows = [
            {'id': 'FIND-001', 'title': 'Primary',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'Duplicate of primary',
             'duplicate_of': 'FIND-001'},
        ]
        out = render(rows)
        document = out['html']
        self.assertTrue(document.startswith('<!doctype html>'))
        for marker in ('<html lang="en">', '<head>', '<meta charset="utf-8">',
                       '<body>', '<main>', '<h1>Evidence summary</h1>'):
            self.assertIn(marker, document)
        self.assertEqual(document.count('<html'), 1)
        # One JSON data block plus one inline, local-only application script.
        self.assertEqual(document.count('<script'), 2)
        self.assertEqual(document.count('</script>'), 2)
        self.assertEqual(document.count('data-rows'), 1)
        for forbidden in ('<link', '<img', '<iframe', '<object', '<embed',
                          '@import', 'url(', 'http://', 'https://'):
            self.assertNotIn(forbidden, document)
        self.assertIn('<th scope="row">Total records</th><td>2</td>',
                      document)
        self.assertIn('<th scope="row">Unique primaries</th><td>1</td>',
                      document)
        self.assertIn('<th scope="row">Duplicates</th><td>1</td>', document)
        self.assertIn('<th scope="row">Incomplete</th><td>0</td>', document)
        for heading in ('Final verdict distribution', 'Confirmation types',
                        'Records'):
            self.assertIn(heading, document)
        self.assertIn('<td>FIND-001</td>', document)
        self.assertIn('<td>FIND-002</td>', document)
        self.assertLess(document.index('<td>FIND-001</td>'),
                        document.index('<td>FIND-002</td>'))
        self.assertEqual(embedded_payload(document),
                         json.loads(out['json']))

    def test_html_escapes_hostile_data_and_survives_script_breakout(self):
        title = ('</script><script>alert("x")</script> & '
                 '<img src=x onerror=alert(1)> "quoted" \'single\' 中文')
        rows = [{
            'id': 'FIND-001', 'title': title,
            'final_verdict': '<svg onload=alert(1)>',
            'confirmation_type': 'BOTH',
            'extra': {'note': '</script><!-- & <b>'},
        }]
        out = render(rows)
        document = out['html']
        self.assertNotIn('<script>', document)
        self.assertNotIn('</script><script>', document)
        self.assertNotIn('<img', document)
        self.assertNotIn('<svg', document)
        self.assertNotIn('<b>', document)
        self.assertEqual(document.count('<script'), 2)
        self.assertEqual(document.count('</script>'), 2)
        self.assertIn('&lt;script&gt;', document)
        self.assertIn('&lt;/script&gt;', document)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', document)
        self.assertIn('&amp;', document)
        self.assertIn('&quot;quoted&quot;', document)
        self.assertIn('&#x27;single&#x27;', document)
        self.assertIn('中文', document)
        start = document.index(SCRIPT_START) + len(SCRIPT_START)
        end = document.index('</script>', start)
        embedded = document[start:end]
        self.assertNotIn('<', embedded)
        self.assertNotIn('>', embedded)
        self.assertNotIn('&', embedded)
        self.assertEqual(json.loads(embedded), json.loads(out['json']))

    def test_markdown_escapes_html_and_neutralizes_markdown_syntax(self):
        title = ('![pixel](https://evil.invalid/p.png) '
                 '[link](javascript:alert(1)) *bold* `code` | pipe\n'
                 '# forged heading\n- forged item & '
                 '<script>alert(1)</script> "q" \'s\' 中文')
        rows = [{
            'id': 'FIND-001', 'title': title,
            'final_verdict': '<img src=x onerror=alert(1)>',
        }]
        markdown = render(rows)['md']
        self.assertNotIn('<script>', markdown)
        self.assertNotIn('</script>', markdown)
        self.assertNotIn('<img', markdown)
        self.assertEqual(markdown.count('<'), 0)
        self.assertNotIn('![pixel](', markdown)
        self.assertNotIn('[link](', markdown)
        self.assertNotIn('*bold*', markdown)
        self.assertNotIn('`code`', markdown)
        for line in markdown.splitlines():
            self.assertFalse(line.startswith('# forged'))
            self.assertFalse(line.startswith('- forged'))
        self.assertIn('&lt;script&gt;', markdown)
        self.assertIn('&lt;/script&gt;', markdown)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', markdown)
        self.assertIn('&amp;', markdown)
        self.assertIn('&quot;q&quot;', markdown)
        self.assertIn('&#x27;s&#x27;', markdown)
        self.assertIn('中文', markdown)

    def test_markdown_neutralizes_bare_autolinks_with_dynamic_code_fences(self):
        title = ('https://example.com/a`b www.example.org/c``d '
                 'person`tag@example.com www.example.net '
                 'user@example_site.com')
        rows = [{'id': 'FIND-001', 'title': title}]
        out = render(rows)
        markdown = out['md']
        self.assertIn('``https://example.com/a`b``', markdown)
        self.assertIn('```www.example.org/c``d```', markdown)
        self.assertIn('``person`tag@example.com``', markdown)
        self.assertIn('`www.example.net`', markdown)
        self.assertIn('`user@example_site.com`', markdown)
        self.assertEqual(json.loads(out['json'])['rows'], rows)
        self.assertIn(title, out['html'])

    def test_markdown_and_html_show_summary_and_per_row_duplicate_view(self):
        rows = [
            {'id': 'FIND-001', 'title': 'Primary',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'Duplicate',
             'duplicate_of': 'FIND-001'},
        ]
        out = render(rows)
        markdown = out['md']
        for line in ('- Total records: 2',
                     '- Unique primaries: 1',
                     '- Duplicates: 1',
                     '- Incomplete: 0',
                     '- CONFIRMED: 1',
                     '- LIKELY_TRUE: 0',
                     '- INCONCLUSIVE: 0',
                     '- LIKELY_FALSE: 0',
                     '- FALSE_POSITIVE: 0',
                     '- STATIC_ONLY: 0',
                     '- DYNAMIC_ONLY: 0',
                     '- BOTH: 1',
                     '- NONE: 0'):
            self.assertIn(line, markdown)
        self.assertLess(markdown.index('ID: FIND-001'),
                        markdown.index('ID: FIND-002'))
        self.assertIn('Duplicate of: none', markdown)
        self.assertIn('Duplicate of: FIND-001', markdown)
        self.assertIn('State: complete primary', markdown)
        self.assertIn('State: duplicate', markdown)
        document = out['html']
        self.assertLess(document.index('<td>FIND-001</td>'),
                        document.index('<td>FIND-002</td>'))
        self.assertIn('<td>duplicate</td>', document)
        self.assertIn('<td>complete primary</td>', document)
        self.assertIn('<td>none</td>', document)
        self.assertIn('<td>FIND-001</td>', document)

    def test_empty_records_are_labeled_in_markdown_and_html(self):
        out = render([])
        self.assertIn('No records.', out['md'])
        self.assertIn('No records.', out['html'])
        self.assertEqual(embedded_payload(out['html']),
                         json.loads(out['json']))

    def test_missing_null_and_empty_fields_display_as_missing(self):
        rows = [
            {'id': 'FIND-001', 'title': 'absent'},
            {'id': 'FIND-002', 'title': 'null', 'final_verdict': None,
             'confirmation_type': None, 'confidence': None},
            {'id': 'FIND-003', 'title': 'empty', 'final_verdict': '',
             'confirmation_type': '', 'confidence': ''},
        ]
        out = render(rows)
        for row_id in ('FIND-001', 'FIND-002', 'FIND-003'):
            cells = html_record_cells(out['html'], row_id)
            self.assertEqual(cells[4], 'missing')
            self.assertEqual(cells[5], 'missing')
            self.assertEqual(cells[6], 'missing')
        for line in (
                '| FIND-001 | absent | incomplete primary | missing '
                '| missing | none |',
                '| FIND-002 | null | incomplete primary | missing '
                '| missing | none |',
                '| FIND-003 | empty | incomplete primary | missing '
                '| missing | none |'):
            self.assertIn(line, out['md'])

    def test_table_caption_states_default_id_ascending_sort(self):
        document = render([
            {'id': 'FIND-002', 'title': 'B'},
            {'id': 'FIND-001', 'title': 'A'},
        ])['html']
        caption = document.split('<caption>', 1)[1].split('</caption>', 1)[0]
        self.assertIn('Default sort: ID ascending', caption)
        self.assertNotIn('report order', caption)


class ReportLogRedactionTests(unittest.TestCase):
    def test_common_raw_log_aliases_are_redacted_at_any_depth(self):
        aliases = (
            'rawLog', 'RawLog', 'raw_log', 'log_data', 'logData',
            'log-data', 'trace', 'stackTrace', 'stack_trace',
            'stdout', 'stderr', 'stdout_text', 'trace_output',
            'testOutput', 'command_output', 'run_log', 'errorLog',
            'traceback',
        )
        row = {'id': 'FIND-001', 'title': 'A'}
        for index, key in enumerate(aliases):
            row[key] = f'SECRET-{index}'
        row['nested'] = [
            {'log_data': 'NESTED-SECRET', 'note': 'visible'},
            {'logData': 'NESTED-SECRET-TOO'},
        ]
        row['output'] = {'exit_code': 1, 'result': 'legitimate output'}
        row['outputs'] = [{'name': 'legitimate output list'}]
        row['log_ref'] = 'logs/run-1.txt#L2'
        row['trace_ref'] = 'traces/trace-1.json'
        row['logRef'] = 'logs/run-1.txt#L3'
        row['traceRefs'] = ['traces/trace-1.json#L2']
        row['source_ref'] = 'sec-1'
        out = render([row])
        for output in out.values():
            self.assertNotIn('SECRET', output)
        payload = json.loads(out['json'])
        rendered = payload['rows'][0]
        for key in aliases:
            self.assertEqual(rendered[key], '[redacted raw log]')
        self.assertEqual(rendered['nested'][0]['log_data'],
                         '[redacted raw log]')
        self.assertEqual(rendered['nested'][0]['note'], 'visible')
        self.assertEqual(rendered['nested'][1]['logData'],
                         '[redacted raw log]')
        self.assertEqual(rendered['output'], row['output'])
        self.assertEqual(rendered['outputs'], row['outputs'])
        self.assertEqual(rendered['log_ref'], 'logs/run-1.txt#L2')
        self.assertEqual(rendered['trace_ref'], 'traces/trace-1.json')
        self.assertEqual(rendered['logRef'], 'logs/run-1.txt#L3')
        self.assertEqual(rendered['traceRefs'],
                         ['traces/trace-1.json#L2'])
        self.assertEqual(rendered['source_ref'], 'sec-1')
        self.assertEqual(payload['summary']['total_records'], 1)
        for name in ('md', 'html'):
            self.assertIn('logs/run-1.txt#L3', out[name])
            self.assertIn('traces/trace-1.json#L2', out[name])

    def test_redaction_contract_is_documented_in_module_and_render_docstrings(self):
        module_doc = ' '.join((report_module.__doc__ or '').lower().split())
        render_doc = ' '.join(
            (report_module.render.__doc__ or '').lower().split())
        for phrase in ('already-redacted public display rows',
                       'not an automatic secret sanitizer',
                       'arbitrary free text',
                       'not complete sanitization'):
            self.assertIn(phrase, module_doc)
        self.assertIn('already-redacted public display rows', render_doc)
        self.assertIn('presentation only', render_doc)
        self.assertIn('caller', render_doc)

    def test_raw_log_fields_are_redacted_and_references_are_kept(self):
        rows = [{
            'id': 'FIND-001', 'title': 'A',
            'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH',
            'log': 'TOP-SECRET-TOKEN',
            'logs': ['TOP-SECRET-TOKEN'],
            'stdout': 'TOP-SECRET-TOKEN',
            'nested': {'stderr': 'TOP-SECRET-TOKEN', 'note': 'safe'},
            'log_ref': 'logs/run-1.txt#L2',
            'log_refs': ['logs/run-1.txt#L3', 'logs/run-2.txt#L1'],
            'source_ref': '/runs/0/results/0',
        }]
        before = deepcopy(rows)
        out = render(rows)
        self.assertEqual(rows, before)
        for output in out.values():
            self.assertNotIn('TOP-SECRET-TOKEN', output)
        row = json.loads(out['json'])['rows'][0]
        self.assertNotIn('TOP-SECRET-TOKEN', json.dumps(row))
        self.assertEqual(row['log_ref'], 'logs/run-1.txt#L2')
        self.assertEqual(row['log_refs'],
                         ['logs/run-1.txt#L3', 'logs/run-2.txt#L1'])
        self.assertEqual(row['source_ref'], '/runs/0/results/0')
        self.assertEqual(row['nested']['note'], 'safe')
        self.assertEqual(json.loads(out['json'])['summary']
                         ['verdict_distribution']['CONFIRMED'], 1)

    def test_log_references_are_displayed_in_markdown_and_html(self):
        rows = [{
            'id': 'FIND-001', 'title': 'A',
            'log_ref': 'logs/run-1.txt#L2',
            'source_ref': 'sec-1',
        }]
        out = render(rows)
        for name in ('md', 'html'):
            self.assertIn('logs/run-1.txt#L2', out[name])
            self.assertIn('sec-1', out[name])


class ReportMetadataTests(unittest.TestCase):
    def test_metadata_is_optional_copied_and_displayed(self):
        rows = [{
            'id': 'FIND-001', 'title': 'Primary',
            'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH',
        }]
        default = render(rows)
        default_payload = json.loads(default['json'])
        self.assertEqual(set(default_payload), {'summary', 'rows'})
        self.assertNotIn('## Metadata', default['md'])
        self.assertNotIn('<h2>Metadata</h2>', default['html'])

        metadata = {
            'report_version': 'report-v1',
            'environment': {
                'isolation': 'specified_isolated', 'network': 'disabled',
            },
            'elapsed_seconds': 37,
        }
        before = deepcopy(metadata)
        out = render(rows, metadata=metadata)
        payload = json.loads(out['json'])
        self.assertEqual(set(payload), {'summary', 'rows', 'metadata'})
        self.assertEqual(payload['metadata'], metadata)
        self.assertEqual(payload['summary'], default_payload['summary'])
        self.assertEqual(payload['rows'], default_payload['rows'])
        self.assertEqual(metadata, before)
        self.assertEqual(embedded_payload(out['html']), payload)
        self.assertIn('## Metadata', out['md'])
        self.assertIn('<h2>Metadata</h2>', out['html'])
        for name in ('md', 'html'):
            for value in ('report-v1', 'network', '37'):
                self.assertIn(value, out[name])
        # Markdown escapes underscores in free text and metadata keys.
        self.assertIn('specified\\_isolated', out['md'])
        self.assertIn('elapsed\\_seconds', out['md'])
        for value in ('specified_isolated', 'elapsed_seconds'):
            self.assertIn(value, out['html'])

    def test_metadata_values_are_escaped_in_markdown_and_html(self):
        metadata = {
            '<img src=x onerror=alert(1)>':
                '</script><script>alert(2)</script>',
            'nested': {'note': '<svg onload=alert(3)> "quoted" 中文'},
        }
        out = render(
            [{'id': 'FIND-001', 'title': 'A'}], metadata=metadata)
        self.assertEqual(json.loads(out['json'])['metadata'], metadata)
        for name in ('md', 'html'):
            self.assertNotIn('<img', out[name])
            self.assertNotIn('<svg', out[name])
            self.assertNotIn('</script><script>', out[name])
            self.assertIn('&lt;img src=x onerror=alert(1)&gt;', out[name])
            self.assertIn('中文', out[name])
        self.assertEqual(out['html'].count('<script'), 2)
        self.assertEqual(out['html'].count('</script>'), 2)

    def test_metadata_is_validated_and_rejected_when_not_json_safe(self):
        rows = [{'id': 'FIND-001', 'title': 'A'}]
        for bad in ([], 'text', 7, True):
            with self.subTest(metadata=bad):
                with self.assertRaisesRegex(ValueError, 'metadata'):
                    render(rows, metadata=bad)
        for bad in ({'number': float('nan')}, {'value': object()},
                    {1: 'non-string key'}, {'bad': '\ud800'}):
            with self.subTest(metadata=bad):
                with self.assertRaisesRegex(ValueError, 'metadata'):
                    render(rows, metadata=bad)


class ReportFindingMarkdownTests(unittest.TestCase):
    def test_finding_template_helper_returns_safe_single_finding_markdown(self):
        row = {
            'id': 'FIND-002',
            'title': ('Finding https://example.invalid/a '
                      '</script><img src=x onerror=alert(1)>'),
            'duplicate_of': 'FIND-001',
            'final_verdict': 'INCONCLUSIVE',
            'confirmation_type': 'NONE',
            'confidence': 'LOW',
            'static_verdict': 'CONFIRMED',
            'dynamic_verdict': 'INCONCLUSIVE',
            'description': ('Line one\n<script>alert(1)</script> '
                            '[link](javascript:alert(1))'),
            'locations': [{
                'path': 'src/a.c', 'function': 'parse',
                'start_line': 10, 'end_line': 12,
            }],
            'supporting': ['proof *bold* <script>alert(1)</script>'],
            'counter': ['counter <img src=x>'],
            'unknowns': ['unknown `value`'],
            'limitations': ['https://example.invalid/limit'],
            'evidence_refs': ['refs/a.json'],
            'log_refs': ['logs/a.txt'],
        }
        markdown = report_module.render_finding(row)
        self.assertIsInstance(markdown, str)
        for value in ('FIND-002', 'FIND-001', 'CONFIRMED',
                      'INCONCLUSIVE', 'src/a.c', 'parse', '12',
                      'proof', 'counter', 'unknown', 'logs/a.txt'):
            self.assertIn(value, markdown)
        self.assertNotIn('<', markdown)
        self.assertNotIn('<img', markdown)
        self.assertNotIn('<script', markdown)
        self.assertIn('&lt;script&gt;', markdown)
        self.assertIn('`https://example.invalid/a`', markdown)
        self.assertIn('\\[link\\]', markdown)
        # A single-finding detail view can show a duplicate whose primary is
        # not part of this one-row view; the link is displayed, not resolved.
        self.assertIn('Duplicate of: FIND-001', markdown)
        self.assertNotIn('## Metadata', markdown)

    def test_finding_template_helper_validates_its_input(self):
        for bad in ([], 'row', {'id': 'FIND-001'},
                    {'id': 'FIND-001', 'title': 'A',
                     'duplicate_of': 'FIND-001'}):
            with self.subTest(row=bad):
                with self.assertRaisesRegex(ValueError, 'row'):
                    report_module.render_finding(bad)
        with self.assertRaisesRegex(ValueError, 'row'):
            report_module.render_finding({
                'id': 'FIND-001', 'title': 'A',
                'nested': {'bad': float('nan')},
            })

    def test_finding_confirmation_uses_only_top_level_confirmation_type(self):
        base = {'id': 'FIND-001', 'title': 'A'}
        for row in ({**base, 'confirmation_type': None, 'basis': 'BOTH'},
                    {**base, 'basis': 'BOTH'}):
            with self.subTest(row=row):
                markdown = report_module.render_finding(row)
                self.assertIn('- Confirmation type: missing', markdown)
                self.assertNotIn('- Confirmation type: BOTH', markdown)
        markdown = report_module.render_finding({
            **base, 'confirmation_type': 'BOTH', 'basis': 'NONE'})
        self.assertIn('- Confirmation type: BOTH', markdown)

    def test_finding_markdown_escapes_line_leading_block_markers(self):
        markers = ['# PWNED head', '> quote', '- item', '+ item',
                   '* item', '1. item', '1) item', '---',
                   '   ### indented heading']
        for marker in markers:
            with self.subTest(marker=marker):
                markdown = report_module.render_finding({
                    'id': 'FIND-001', 'title': 'A',
                    'description': marker,
                })
                block = markdown.split('## Description\n\n', 1)[1].split(
                    '\n\n## Locations', 1)[0]
                self.assertEqual(len(block.splitlines()), 1)
                self.assertFalse(block.lstrip().startswith(
                    ('#', '>', '-', '+', '*', '1.', '1)')))
                self.assertEqual(
                    html.unescape(block).replace('\\', ''), marker)

    def test_finding_markdown_keeps_multiline_text_inline_and_escaped(self):
        description = ('normal text\n# PWNED head\n> quote\n- item\n'
                       '1. item\nlast')
        markdown = report_module.render_finding({
            'id': 'FIND-001', 'title': 'A', 'description': description,
        })
        block = markdown.split('## Description\n\n', 1)[1].split(
            '\n\n## Locations', 1)[0]
        self.assertEqual(block.count('\n'), 0)
        self.assertEqual(
            html.unescape(block).replace('\\', ''), description)
        for escaped in ('normal text&#10;', '\\# PWNED head&#10;',
                        '\\- item&#10;', '1\\. item&#10;'):
            self.assertIn(escaped, block)

    def test_finding_markdown_still_neutralizes_autolinks_after_block_escaping(self):
        markdown = report_module.render_finding({
            'id': 'FIND-001', 'title': 'A',
            'description': '# https://example.invalid/a',
        })
        self.assertIn('\\# `https://example.invalid/a`', markdown)


class ReportCrashStackMarkdownTests(unittest.TestCase):
    def confirmed_row(self, crash_stack):
        return {
            'id': 'FIND-001',
            'title': 'Sanitizer finding',
            'final_verdict': 'CONFIRMED',
            'confirmation_type': 'DYNAMIC_ONLY',
            'crash_stack': crash_stack,
        }

    def assert_crash_stack_block(self, markdown, crash_stack):
        self.assertIn('Sanitizer crash stack', markdown)
        self.assertIn(crash_stack['error_text'], markdown)
        self.assertIn(crash_stack['head_frames'][0], markdown)
        if crash_stack['tail_frames']:
            self.assertIn(crash_stack['tail_frames'][0], markdown)
            self.assertIn(crash_stack['tail_frames'][-1], markdown)
        self.assertIn(crash_stack['summary_text'], markdown)
        self.assertIn(crash_stack['source_log_ref'], markdown)
        for span in crash_stack['source_spans']:
            label = f"{span['part']} {span['start_line']}"
            if span['end_line'] != span['start_line']:
                label += f"-{span['end_line']}"
            self.assertIn(label, markdown)

    def test_249_frame_stack_renders_bounded_excerpt_in_both_markdown_views(self):
        crash_stack, _, _ = crash_stack_valid_case(249)
        row = self.confirmed_row(deepcopy(crash_stack))
        markdown = render([row])['md']
        self.assert_crash_stack_block(markdown, crash_stack)
        self.assertIn('... 219 frames omitted ...', markdown)
        for index in range(20, 239):
            self.assertNotIn(f'#{index} ', markdown)
        self.assertNotIn('CALLBACK skip=1', markdown)

        finding = report_module.render_finding(row)
        self.assertIsInstance(finding, str)
        self.assert_crash_stack_block(finding, crash_stack)
        self.assertIn('... 219 frames omitted ...', finding)
        for index in range(20, 239):
            self.assertNotIn(f'#{index} ', finding)
        self.assertNotIn('CALLBACK skip=1', finding)

    def test_short_stacks_show_all_frames_without_an_omission_marker(self):
        for total_frames, tail_length in ((10, 0), (25, 5)):
            with self.subTest(total_frames=total_frames):
                crash_stack, _, _ = crash_stack_valid_case(total_frames)
                row = self.confirmed_row(deepcopy(crash_stack))
                markdown = render([row])['md']
                self.assertEqual(len(crash_stack['head_frames']),
                                 min(20, total_frames))
                self.assertEqual(len(crash_stack['tail_frames']), tail_length)
                self.assertNotIn('frames omitted', markdown)
                for frame in (crash_stack['head_frames']
                              + crash_stack['tail_frames']):
                    self.assertIn(frame, markdown)
                self.assert_crash_stack_block(markdown, crash_stack)

    def test_v2_stack_shows_issue_type_and_symbolized_file_lines(self):
        crash_stack, _, _ = crash_stack_v2_case(40)
        row = self.confirmed_row(deepcopy(crash_stack))
        markdown = render([row])['md']
        finding = report_module.render_finding(row)
        for text in (markdown, finding):
            self.assertIn(
                'Issue type: AddressSanitizer: stack-overflow', text)
            self.assertIn('... 20 frames omitted ...', text)
            self.assertIn('Symbolized 20/20 frames (addr2line 1.0)', text)
            for frame in (crash_stack['head_frames']
                          + crash_stack['tail_frames']):
                index = int(frame.split('#', 1)[1].split(' ', 1)[0])
                self.assertIn(
                    f'  →  frame_{index} '
                    f'(src/frame_{index:03d}.c:{index + 10})',
                    text)
            self.assertNotIn('#10 ', text)

    def test_frames_are_html_escaped_in_a_longer_dynamic_fence(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        hostile = (
            '    #0 0x0 in <script>alert("x")</script> '
            '`tick` ```triple```'
        )
        crash_stack = deepcopy(crash_stack)
        crash_stack['head_frames'][0] = hostile
        row = self.confirmed_row(crash_stack)
        for markdown in (render([row])['md'],
                         report_module.render_finding(row)):
            self.assertNotIn('<script>', markdown)
            self.assertNotIn('</script>', markdown)
            self.assertIn('&lt;script&gt;', markdown)
            self.assertIn('&lt;/script&gt;', markdown)
            self.assertIn(hostile.replace('<', '&lt;').replace('>', '&gt;'),
                          markdown)
            self.assertIn('````text\n', markdown)
            self.assertIn('\n````', markdown)

    def test_source_caption_uses_markdown_escaping_for_untrusted_reference(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        crash_stack = deepcopy(crash_stack)
        crash_stack['source_log_ref'] = (
            'logs/www.example.com/a`b_<script>name*.log')
        row = self.confirmed_row(crash_stack)
        for markdown in (render([row])['md'],
                         report_module.render_finding(row)):
            self.assertNotIn('<script>', markdown)
            self.assertIn('&lt;script&gt;', markdown)
            # _md_text wraps the bare GFM autolink candidate, including its
            # backtick, in a renderer-created code span. Plain HTML escaping
            # would leave an active autolink and an unescaped Markdown tick.
            self.assertIn('``www.example.com/a`b_``', markdown)
            self.assertIn(r'&lt;script&gt;name\*.log', markdown)
            self.assertIn('error ' + str(
                crash_stack['source_spans'][0]['start_line']), markdown)

    def test_json_rows_preserve_the_structured_crash_stack_exactly(self):
        crash_stack, _, _ = crash_stack_valid_case(249)
        row = self.confirmed_row(deepcopy(crash_stack))
        out = render([row])
        self.assertEqual(
            json.loads(out['json'])['rows'][0]['crash_stack'], crash_stack)
        self.assertNotIn('CALLBACK skip=1', out['json'])

    def test_rows_without_a_crash_stack_mapping_have_no_section(self):
        base = {'id': 'FIND-001', 'title': 'A',
                'final_verdict': 'CONFIRMED'}
        for crash_stack in (None, '', 'text', [], 7, {}):
            with self.subTest(crash_stack=crash_stack):
                row = {**base, 'crash_stack': crash_stack}
                for markdown in (render([row])['md'],
                                 report_module.render_finding(row)):
                    self.assertNotIn('Sanitizer crash stack', markdown)


class ReportCrashStackHtmlTests(unittest.TestCase):
    """Static HTML/JS contract coverage; these tests do not run a browser."""

    def confirmed_row(self, crash_stack):
        return {
            'id': 'FIND-001',
            'title': 'Sanitizer finding',
            'final_verdict': 'CONFIRMED',
            'confirmation_type': 'DYNAMIC_ONLY',
            'crash_stack': crash_stack,
        }

    def test_interactive_html_renders_crash_stack_only_through_text_nodes(self):
        crash_stack, _, _ = crash_stack_valid_case(249)
        row = self.confirmed_row(deepcopy(crash_stack))
        document = render([row])['html']
        script = js_script(document)
        for token in (
                'function crashStackText(stack)',
                'function crashStackSourceText(stack)',
                'function appendCrashStack(panel, row)',
                'pre.textContent = crashStackText(crashStack)',
                'appendCrashStack(panel, row);',
                'if (!isObject(row.crash_stack)) return;',
                "if (omitted > 0) lines.push('... ' + omitted + ' frames omitted ...');",
                '.crash-stack { white-space: pre-wrap; overflow-wrap: anywhere; }'):
            with self.subTest(token=token):
                self.assertIn(token, document if token.startswith('.')
                              else script)
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML',
                          'document.write'):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, document)
        self.assertNotIn(crash_stack['error_text'], script)
        self.assertNotIn(crash_stack['summary_text'], script)
        open_detail = re.search(
            r'function openDetail\(rowId, trigger\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        evidence = open_detail.index(
            "addTextList(panel, 'Evidence and log references'")
        appended = open_detail.index('appendCrashStack(panel, row);')
        fields = open_detail.index('var dataSection = ')
        self.assertLess(evidence, appended)
        self.assertLess(appended, fields)

    def test_hostile_frame_text_stays_inside_the_script_safe_data_block(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        crash_stack = deepcopy(crash_stack)
        hostile = '    #0 0x0 in <script>alert("x")</script> & `tick`'
        crash_stack['head_frames'][0] = hostile
        document = render([self.confirmed_row(crash_stack)])['html']
        self.assertNotIn('<script>alert', document)
        self.assertEqual(document.count('<script'), 2)
        self.assertIn('\\u003cscript\\u003ealert', document)
        self.assertIn('function crashStackText(stack)', js_script(document))

    @unittest.skipUnless(shutil.which('node'), 'Node.js required for template execution')
    def test_html_frame_text_and_caption_with_partial_annotations(self):
        stack, _, _ = crash_stack_v2_case(40)
        stack['source_annotations'] = stack['source_annotations'][1:][::-1]
        script = js_script(render([self.confirmed_row(stack)])['html'])
        names = ('isObject', 'displayText', 'hasOwnKey', 'crashStackText',
                 'crashStackSourceText')
        functions = [re.search(r'function ' + name + r'\(.*?\n  \}', script,
                               re.DOTALL).group() for name in names]
        program = '\n'.join(functions) + '''
const stack = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
console.log(JSON.stringify([crashStackText(stack), crashStackSourceText(stack)]));
'''
        text, caption = json.loads(subprocess.check_output(
            ['node', '-e', program], input=json.dumps(stack), text=True, timeout=10))
        lines = text.splitlines()
        self.assertEqual(lines[1], stack['head_frames'][0])
        self.assertEqual(lines[11], '... 20 frames omitted ...')
        frames = lines[1:11] + lines[12:-1]
        self.assertEqual(len(frames), 20)
        for line, number in zip(frames[1:], [*range(1, 10), *range(30, 40)]):
            self.assertIn(f'#{number} ', line)
            self.assertTrue(line.endswith(
                f'  ->  frame_{number} (src/frame_{number:03d}.c:{number + 10})'))
        self.assertIn('Symbolized 19/20 frames', caption)

    def test_interactive_html_supports_issue_type_and_symbolized_frames(self):
        crash_stack, _, _ = crash_stack_v2_case(40)
        row = self.confirmed_row(deepcopy(crash_stack))
        script = js_script(render([row])['html'])
        for token in (
                'Array.isArray(stack.source_annotations)',
                'function displayFrame(frame)',
                'lines.push(displayFrame(head[i]))',
                'lines.push(displayFrame(tail[i]))',
                "section.appendChild(element('p', 'muted',",
                "'Issue type: '",
                "'; Symbolized ' + annotations.length + '/' + shown + ' frames ('"):
            with self.subTest(token=token):
                self.assertIn(token, script)


def attribution_status(review_state, **overrides):
    status = {
        'review_state': review_state,
        'current_owner': None,
        'confidence': None,
        'public_basis': None,
        'public_difference': None,
        'disagreement_fields': [],
        'human_pending': False,
        'needs_review': False,
        'unresolved': False,
        'stale_reason_codes': [],
    }
    status.update(overrides)
    return status


def attributed_row(record_id, review_state, *, title='Finding', **overrides):
    return {
        'id': record_id,
        'title': title,
        'final_verdict': 'CONFIRMED',
        'confirmation_type': 'DYNAMIC_ONLY',
        'attribution': attribution_status(review_state, **overrides),
    }


class ReportAttributionReviewTests(unittest.TestCase):
    """Static bilingual attribution contract; no browser is started here."""

    PUBLIC_ATTRIBUTION_FIELDS = {
        'review_state', 'current_owner', 'confidence', 'public_basis',
        'public_difference', 'disagreement_fields', 'human_pending',
        'needs_review', 'unresolved', 'stale_reason_codes',
    }

    def six_state_rows(self):
        return [
            attributed_row(
                'FIND-001', 'AGREED', current_owner='TARGET',
                confidence='HIGH', public_basis='Approved public basis.'),
            attributed_row(
                'FIND-002', 'ATTRIBUTION_CONFLICT',
                # These private/conflicting values must be stripped by the
                # public projection; a conflict never displays an owner.
                current_owner='SANITIZER', confidence='HIGH',
                public_basis='Hidden conflict basis.',
                public_difference='Approved public difference.',
                disagreement_fields=['owner', 'confidence'],
                human_pending=True),
            attributed_row(
                'FIND-003', 'ADJUDICATED', current_owner='HARNESS',
                public_basis='Approved adjudication basis.',
                public_difference='Approved public difference.',
                disagreement_fields=['owner']),
            attributed_row(
                'FIND-004', 'UNDETERMINED',
                current_owner='UNDETERMINED', confidence='LOW',
                public_basis='Both reviews could not determine an owner.',
                unresolved=True),
            attributed_row(
                'FIND-005', 'STALE',
                # Stale statuses must not expose the pre-staleness values.
                current_owner='TARGET', confidence='HIGH',
                public_basis='Hidden stale basis.',
                public_difference='Hidden stale difference.',
                disagreement_fields=['owner'],
                needs_review=True,
                stale_reason_codes=[
                    'MATERIALS_CHANGED', 'INDEXED_RECORD_MISSING'],
            ),
            attributed_row(
                'FIND-006', 'PENDING',
                # Pending statuses must not expose a proposed owner/basis.
                current_owner='TARGET', confidence='MEDIUM',
                public_basis='Hidden pending basis.',
                public_difference='Hidden pending difference.',
                disagreement_fields=['public_basis'],
                needs_review=True),
        ]

    def test_rows_without_attribution_render_no_section_or_placeholder(self):
        for value in (None, '', 'text', [], 7, {},
                      {'review_state': 'NOT_A_STATE'}):
            with self.subTest(attribution=value):
                row = {'id': 'FIND-001', 'title': 'No attribution review',
                       'attribution': value}
                out = render([row])
                finding = report_module.render_finding(row)
                self.assertNotIn('Attribution review', out['md'])
                self.assertNotIn('Attribution review', finding)
                self.assertNotIn('attribution', json.loads(out['json'])['rows'][0])
                document = out['html']
                self.assertNotIn('attribution', embedded_payload(document)['rows'][0])
                self.assertNotIn('<section class="attribution-review"', document)
                script = js_script(document)
                self.assertIn(
                    'if (!isObject(row.attribution)) return;', script)

    def test_six_review_states_render_in_markdown_summary_and_detail(self):
        rows = self.six_state_rows()
        out = render(rows)
        markdown = out['md']
        self.assertEqual(markdown.count('##### Attribution review'), 6)
        expected = {
            'FIND-001': ('Agreed (AGREED)', 'Target (TARGET)', 'High (HIGH)',
                         'Approved public basis.'),
            'FIND-002': ('Attribution conflict (ATTRIBUTION_CONFLICT)',
                         'unavailable', 'unavailable'),
            'FIND-003': ('Adjudicated (ADJUDICATED)', 'Harness (HARNESS)',
                         'unavailable', 'Approved adjudication basis.'),
            'FIND-004': ('Undetermined (UNDETERMINED)',
                         'Undetermined (UNDETERMINED)', 'Low (LOW)'),
            'FIND-005': ('Stale (STALE)', 'unavailable', 'unavailable'),
            'FIND-006': ('Pending comparison (PENDING)', 'unavailable',
                         'unavailable'),
        }
        for row_id, values in expected.items():
            start = markdown.index(f'- ID: {row_id}')
            end = markdown.find('\n#### Record ', start + 1)
            section = markdown[start:end if end != -1 else None]
            with self.subTest(row=row_id):
                self.assertIn('##### Attribution review', section)
                self.assertIn(f'- Review state: {values[0]}', section)
                self.assertIn(f'- Current owner: {values[1]}', section)
                self.assertIn(f'- Confidence: {values[2]}', section)
                for value in values[3:]:
                    self.assertIn(value, section)
                for forbidden in ('undefined', 'None', 'PRIVATE_',
                                  'Hidden '):
                    self.assertNotIn(forbidden, section)

        agreed = markdown.split('- ID: FIND-001', 1)[1].split(
            '\n#### Record ', 1)[0]
        self.assertIn('- Public difference: none', agreed)
        self.assertIn('- Disagreement fields: none', agreed)
        self.assertIn('- Human pending: No', agreed)
        self.assertIn('- Needs review: No', agreed)
        self.assertIn('- Unresolved: No', agreed)
        self.assertIn('- Stale reason codes: none', agreed)

        conflict = markdown.split('- ID: FIND-002', 1)[1].split(
            '\n#### Record ', 1)[0]
        for line in (
                '- Public basis: unavailable',
                '- Public difference: Approved public difference.',
                '- Disagreement fields: Owner (owner), Confidence (confidence)',
                '- Human pending: Yes',
                '- Needs review: No',
                '- Unresolved: No',
                '- Stale reason codes: none'):
            self.assertIn(line, conflict)
        self.assertNotIn('SANITIZER', conflict)
        self.assertNotIn('Hidden conflict basis', conflict)

        adjudicated = markdown.split('- ID: FIND-003', 1)[1].split(
            '\n#### Record ', 1)[0]
        self.assertIn('- Public basis: Approved adjudication basis.',
                      adjudicated)
        self.assertIn('- Disagreement fields: Owner (owner)', adjudicated)
        self.assertIn('- Human pending: No', adjudicated)

        undetermined = markdown.split('- ID: FIND-004', 1)[1].split(
            '\n#### Record ', 1)[0]
        self.assertIn('- Unresolved: Yes', undetermined)
        self.assertIn('- Public basis: Both reviews could not determine an owner.',
                      undetermined)

        stale = markdown.split('- ID: FIND-005', 1)[1].split(
            '\n#### Record ', 1)[0]
        self.assertIn('- Needs review: Yes', stale)
        self.assertIn('- Public difference: none', stale)
        self.assertIn('- Disagreement fields: none', stale)
        self.assertIn('- Stale reason codes: Indexed record missing '
                      '(INDEXED_RECORD_MISSING), Materials changed '
                      '(MATERIALS_CHANGED)', stale)
        for hidden in ('TARGET', 'HIGH', 'Hidden stale basis',
                       'Hidden stale difference'):
            self.assertNotIn(hidden, stale)

        pending = markdown.split('- ID: FIND-006', 1)[1].split(
            '\n#### Record ', 1)[0]
        self.assertIn('- Needs review: Yes', pending)
        self.assertIn('- Public basis: unavailable', pending)
        for hidden in ('TARGET', 'MEDIUM', 'Hidden pending basis',
                       'Hidden pending difference'):
            self.assertNotIn(hidden, pending)

        for row in rows:
            with self.subTest(finding=row['id']):
                finding = report_module.render_finding(row)
                self.assertIn('## Attribution review', finding)
                self.assertIn('Review state:', finding)
        finding = report_module.render_finding(rows[1])
        self.assertIn(
            '- Current owner: unavailable', finding)
        self.assertIn(
            '- Disagreement fields: Owner (owner), Confidence (confidence)',
            finding)
        self.assertIn('- Public difference: Approved public difference.',
                      finding)

    def test_attribution_section_follows_crash_stack_in_both_markdown_views(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        row = attributed_row(
            'FIND-001', 'AGREED', current_owner='TARGET',
            confidence='HIGH', public_basis='Public basis only.')
        row['crash_stack'] = deepcopy(crash_stack)
        out = render([row])
        for name, text in (
                ('summary', out['md']),
                ('finding', report_module.render_finding(row))):
            with self.subTest(view=name):
                self.assertGreater(text.index('Attribution review'),
                                   text.index('Sanitizer crash stack'))
                self.assertLess(text.index('Attribution review'),
                                text.index('Public basis: Public basis only.'))
        # A review summary remains visible even without any stack excerpt.
        bare = attributed_row(
            'FIND-002', 'AGREED', current_owner='TARGET',
            confidence='HIGH', public_basis='No stack needed.')
        self.assertIn('Attribution review', render([bare])['md'])
        self.assertIn('Attribution review',
                      report_module.render_finding(bare))
        self.assertNotIn('Sanitizer crash stack', render([bare])['md'])

    def test_interactive_html_appends_attribution_after_crash_stack_safely(self):
        rows = self.six_state_rows()
        out = render(rows)
        document = out['html']
        script = js_script(document)
        for token in (
                'function appendAttribution(panel, row)',
                'appendAttribution(panel, row);',
                'if (!isObject(row.attribution)) return;',
                "section.appendChild(element('h4', null, 'Attribution review'));",
                "add('Review state'",
                "add('Current owner'",
                "add('Confidence'",
                "add('Public basis'",
                "add('Public difference'",
                "add('Disagreement fields'",
                "add('Human pending'",
                "add('Needs review'",
                "add('Unresolved'",
                "add('Stale reason codes'",
                ):
            with self.subTest(token=token):
                self.assertIn(token, script)
        open_detail = re.search(
            r'function openDetail\(rowId, trigger\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        appended_crash = open_detail.index('appendCrashStack(panel, row);')
        appended_attr = open_detail.index('appendAttribution(panel, row);')
        fields = open_detail.index('var dataSection = ')
        self.assertLess(appended_crash, appended_attr)
        self.assertLess(appended_attr, fields)
        body = re.search(
            r'function appendAttribution\(panel, row\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        self.assertIn('element(', body)
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML',
                          'document.write', '${'):
            self.assertNotIn(forbidden, body)
        payload = embedded_payload(document)
        for row in payload['rows']:
            self.assertEqual(set(row['attribution']),
                             self.PUBLIC_ATTRIBUTION_FIELDS)

    def test_hostile_attribution_text_is_escaped_on_all_outputs(self):
        hostile = ('<script>alert("x")</script> & `tick`\n'
                   "second 'single' line </script>")
        rows = [
            attributed_row(
                'FIND-001', 'ATTRIBUTION_CONFLICT',
                public_difference=hostile,
                disagreement_fields=['public_basis'],
                human_pending=True),
            attributed_row(
                'FIND-002', 'AGREED', current_owner='TARGET',
                confidence='HIGH', public_basis=hostile),
        ]
        out = render(rows)
        markdown = out['md']
        finding = report_module.render_finding(rows[1])
        for name, text in (('summary', markdown), ('finding', finding)):
            with self.subTest(markdown=name):
                self.assertNotIn('<script>', text)
                self.assertNotIn('</script>', text)
                self.assertNotIn('<', text)
                self.assertIn('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
                              text)
                self.assertIn('&lt;/script&gt;', text)
                self.assertIn('\\`tick\\`', text)
                self.assertIn('&#x27;single&#x27;', text)
                self.assertIn('second &#x27;single&#x27; line', text)
        self.assertNotIn('`tick`', markdown)
        finding_section = finding.split('## Attribution review\n\n', 1)[1].split(
            '\n\n## Available row data', 1)[0]
        self.assertNotIn('`tick`', finding_section)
        self.assertIn('\\`tick\\`', finding_section)
        document = out['html']
        self.assertNotIn('<script>alert', document)
        self.assertEqual(document.count('<script'), 2)
        self.assertEqual(document.count('</script>'), 2)
        start = document.index(SCRIPT_START) + len(SCRIPT_START)
        end = document.index('</script>', start)
        embedded = document[start:end]
        self.assertNotIn('<', embedded)
        self.assertNotIn('>', embedded)
        self.assertNotIn('&', embedded)
        payload = json.loads(embedded)
        self.assertEqual(payload['rows'][0]['attribution']['public_difference'],
                         hostile.replace('\n', ' '))
        self.assertEqual(payload['rows'][1]['attribution']['public_basis'],
                         hostile.replace('\n', ' '))
        script = js_script(document)
        self.assertNotIn('alert("x")', script)

    def test_private_attribution_fields_are_not_rendered_or_embedded(self):
        row = attributed_row(
            'FIND-001', 'ADJUDICATED', current_owner='HARNESS',
            public_basis='Approved public rationale.',
            public_difference='Approved public difference.',
            disagreement_fields=['owner'])
        row['attribution'].update({
            'private_reason': 'PRIVATE_SENTINEL private reasoning',
            'actor': 'PRIVATE_SENTINEL actor',
            'history': [{'rationale': 'PRIVATE_SENTINEL history'}],
            'adjudication_ref': {'id': 'PRIVATE_SENTINEL record'},
            'comparison_ref': {'id': 'PRIVATE_SENTINEL comparison'},
            'dependencies': [{'id': 'PRIVATE_SENTINEL dependency'}],
            'nested': {'private_reason': 'PRIVATE_SENTINEL nested'},
            'raw_log': 'PRIVATE_SENTINEL full log',
        })
        out = render([row])
        finding = report_module.render_finding(row)
        payload = json.loads(out['json'])
        self.assertEqual(set(payload['rows'][0]['attribution']),
                         self.PUBLIC_ATTRIBUTION_FIELDS)
        for name, text in (('json', out['json']), ('summary md', out['md']),
                           ('summary html', out['html']),
                           ('finding md', finding)):
            with self.subTest(output=name):
                self.assertNotIn('PRIVATE_SENTINEL', text)
        self.assertEqual(
            payload['rows'][0]['attribution']['public_basis'],
            'Approved public rationale.')
        self.assertNotIn('private_reason',
                         payload['rows'][0]['attribution'])
        self.assertIn('Attribution review', out['md'])
        self.assertIn('Attribution review', finding)

    def test_attribution_counts_cover_full_rows_independent_of_order(self):
        rows = [
            attributed_row('FIND-001', 'AGREED', current_owner='TARGET',
                           confidence='HIGH'),
            attributed_row('FIND-004', 'ATTRIBUTION_CONFLICT',
                           human_pending=True),
            attributed_row('FIND-002', 'ATTRIBUTION_CONFLICT',
                           human_pending=True),
            attributed_row('FIND-003', 'STALE', needs_review=True,
                           stale_reason_codes=['MATERIALS_CHANGED']),
            attributed_row('FIND-005', 'PENDING', needs_review=True),
            attributed_row('FIND-006', 'ADJUDICATED',
                           current_owner='TARGET',
                           public_basis='Final public basis.'),
            {'id': 'FIND-007', 'title': 'No review yet'},
            {'id': 'FIND-008', 'title': 'Invalid review',
             'attribution': {'review_state': 'BAD'}},
        ]
        for order, ordered in (('forward', rows), ('reverse', rows[::-1])):
            with self.subTest(order=order):
                out = render(ordered)
                markdown = out['md']
                for line in (
                        '- Human pending attribution conflicts: 2',
                        '- Pending conflict IDs: FIND-002, FIND-004',
                        '- Other attribution needs review: 2'):
                    self.assertIn(line, markdown)
                document = out['html']
                for label, value in (
                        ('Human pending attribution conflicts', '2'),
                        ('Pending conflict IDs', 'FIND-002, FIND-004'),
                        ('Other attribution needs review', '2')):
                    self.assertIn(
                        f'<th scope="row">{label}</th><td>{value}</td>',
                        document)
                # Counts are rendered into the static summary rather than
                # recalculated from the filtered table subset in JavaScript.
                script = js_script(document)
                apply_filters = re.search(
                    r'function applyFilters\(\) \{(.*?)\n  \}',
                    script, re.DOTALL).group(1)
                self.assertNotIn('review_state', apply_filters)
                self.assertNotIn('human_pending', apply_filters)
                self.assertNotIn('needs_review', apply_filters)
        # Rows without attribution add no placeholder section but do count
        # in the totals only when their public flags say so.
        no_attr = render([{'id': 'FIND-001', 'title': 'A'}])
        self.assertIn('- Human pending attribution conflicts: 0',
                      no_attr['md'])
        self.assertIn('- Pending conflict IDs: none', no_attr['md'])
        self.assertIn('- Other attribution needs review: 0', no_attr['md'])
        self.assertNotIn('Attribution review', no_attr['md'])

    def test_hostile_pending_id_is_escaped_in_summary_counts(self):
        hostile_id = 'FIND-<script>alert("id")</script>`x`'
        row = attributed_row(
            hostile_id, 'ATTRIBUTION_CONFLICT', human_pending=True)
        out = render([row])
        self.assertNotIn('<script>alert("id")', out['html'])
        self.assertNotIn('<script>alert("id")', out['md'])
        self.assertIn('&lt;script&gt;alert(&quot;id&quot;)&lt;/script&gt;',
                      out['html'])
        self.assertIn(
            '- Pending conflict IDs: FIND-&lt;script&gt;alert(&quot;id&quot;)'
            '&lt;/script&gt;\\`x\\`', out['md'])


class ReportTemplateSourceTests(unittest.TestCase):
    def test_templates_are_static_offline_and_html_has_one_data_slot(self):
        templates = (Path(report_module.__file__).resolve().parent.parent
                     / 'templates')
        for name in ('summary.html', 'summary.md', 'finding.md'):
            with self.subTest(template=name):
                path = templates / name
                self.assertTrue(path.is_file())
                self.assertGreater(path.stat().st_size, 0)
        html_template = (templates / 'summary.html').read_text('utf-8')
        self.assertEqual(html_template.count('<!--DATA-->'), 1)
        self.assertIn('{{METADATA_HTML}}', html_template)
        markdown_template = (templates / 'summary.md').read_text('utf-8')
        self.assertIn('{{METADATA_SECTION}}', markdown_template)
        finding_template = (templates / 'finding.md').read_text('utf-8')
        self.assertIn('{{ROW_JSON}}', finding_template)
        document = render([{'id': 'FIND-001', 'title': 'A'}])['html']
        self.assertNotIn('<!--DATA-->', document)
        self.assertEqual(document.count('data-rows'), 1)


class ReportInteractiveHtmlTests(unittest.TestCase):
    def test_offline_ui_hooks_and_safe_javascript_are_present(self):
        rows = [
            {'id': 'FIND-001', 'title': 'Primary',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH',
             'confidence': 'HIGH', 'type': 'heap-buffer-overflow',
             'description': 'parser description',
             'locations': [{'path': 'src/parser.c',
                            'function': 'parse_hdr', 'start_line': 42}],
             'static_verdict': 'CONFIRMED', 'dynamic_verdict': 'REPRODUCED',
             'supporting': ['proof'], 'counter': ['counter'],
             'unknowns': ['unknown'], 'limitations': ['limit'],
             'evidence_refs': ['findings/FIND-001/static/result.json'],
             'log_refs': ['logs/FIND-001.txt']},
            {'id': 'FIND-002', 'title': 'Duplicate copy',
             'duplicate_of': 'FIND-001',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH',
             'confidence': 'HIGH'},
        ]
        document = render(rows)['html']
        for hook in ('id="filter-verdict"', 'id="filter-confirmation"',
                     'id="filter-confidence"', 'id="filter-category"',
                     'id="search-input"', 'id="sort-key"',
                     'id="sort-direction"', 'id="export-json"',
                     'id="reset-filters"', 'id="detail-panel"',
                     'id="records-body"', 'id="result-count"',
                     'id="records-table"'):
            with self.subTest(hook=hook):
                self.assertIn(hook, document)
        for token in ('textContent', 'createElement', 'URL.createObjectURL',
                      'reference_closure_ids', 'original_summary_preserved',
                      'subset', 'Blob', 'aria-live="polite"'):
            with self.subTest(token=token):
                self.assertIn(token, document)
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML',
                          'document.write', 'eval(', 'new Function',
                          'fetch(', 'XMLHttpRequest', 'WebSocket',
                          'sendBeacon', 'localStorage', 'sessionStorage'):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, document)
        self.assertEqual(document.count('<script'), 2)
        self.assertEqual(document.count('data-rows'), 1)
        self.assertIn('for="search-input"', document)
        self.assertIn('<th scope="col">Details</th>', document)
        self.assertIn('aria-controls="detail-panel"', document)

    def test_detail_panel_state_is_rebound_after_table_rerender(self):
        rows = [
            {'id': 'FIND-001', 'title': 'Primary',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'BOTH'},
            {'id': 'FIND-002', 'title': 'Other',
             'final_verdict': 'CONFIRMED', 'confirmation_type': 'NONE'},
        ]
        script = js_script(render(rows)['html'])
        for token in ('activeDetailId', 'activeDetailId = String(rowId);',
                      'function syncDetailAfterRender()',
                      'button.details-button', 'isConnected',
                      'detailTrigger && detailTrigger.isConnected'):
            with self.subTest(token=token):
                self.assertIn(token, script)
        apply_filters = re.search(
            r'function applyFilters\(\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        self.assertIn('syncDetailAfterRender();', apply_filters)
        sync = re.search(
            r'function syncDetailAfterRender\(\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        self.assertIn('closeDetail(false);', sync)
        self.assertIn("setAttribute('aria-expanded', 'true')", sync)
        close = re.search(
            r'function closeDetail\(restoreFocus\) \{(.*?)\n  \}',
            script, re.DOTALL).group(1)
        self.assertIn('detailTrigger && detailTrigger.isConnected', close)
        self.assertIn(
            "detailTrigger.setAttribute('aria-expanded', 'false')", close)

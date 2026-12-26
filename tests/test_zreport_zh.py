"""Task 10–12 tests: dimensions, Chinese render, localization digest checks."""
import json
import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest import mock

import cli_reports
import cli_support
import dimensions
import report_zh
from test_crash_stack import valid_case as crash_stack_valid_case
from test_crash_stack import valid_v2_case as crash_stack_v2_case
from test_cli_resume import ResumeCliTestCase


class LocalizedReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.p = self.root / 'p'; self.p.mkdir()
        self.home = self.root / 'home'; self.home.mkdir()
        self.env = dict(os.environ); self.env['HOME'] = str(self.home)
        self.run_id = cli_support.call(self.p, 'init', env=self.env)['run_id']

    def test_dimensions_keep_dynamic_not_executed_separate_from_applicability(self):
        row = {'id': 'FIND-001', 'title': 'T', 'static_verdict': 'FALSE_POSITIVE',
               'static_status': 'COMPLETED', 'dynamic_status': 'SKIPPED', 'dynamic_verdict': None,
               'final_verdict': 'INCONCLUSIVE', 'confirmation_type': 'NONE'}
        d = dimensions.build_dimensions(row)['dimensions']
        self.assertEqual(d['version_applicability']['status'], 'UNKNOWN')
        self.assertEqual(d['dynamic_execution']['status'], 'SKIPPED')
        self.assertIsNone(d['dynamic_execution']['verdict'])
        self.assertEqual(d['final_verdict']['status'], 'INCONCLUSIVE')
        self.assertEqual(report_zh.display('SKIPPED'), '已跳过')
        self.assertEqual(report_zh.display(None), '—')

    def test_new_run_records_release_versions(self):
        status = cli_support.call(self.p, 'status', '--run', self.run_id, env=self.env)
        run = Path(status['data']['run_dir'])
        versions = json.loads((run / 'metadata.json').read_text())['versions']
        self.assertEqual(versions['rtc'], '0.5.0-rc.1')
        self.assertEqual(versions['skill'], versions['rtc'])
        self.assertEqual(json.loads((run / 'environment.json').read_text())['rtc'],
                         versions['rtc'])

    def test_candidate_to_stable_rehearsal_and_rollback_preserve_run_bytes(self):
        # Exercise actual CLI processes; the stable code is a temporary version fixture.
        from version_fixture import set_fixture_version

        def entry(version):
            skill = self.root / f'skill-{version}'
            shutil.copytree(cli_support.SCRIPTS.parent, skill,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
            set_fixture_version(skill, version)
            return skill / 'scripts/rtc.py'

        candidate = entry('0.5.0-rc.1')
        future = entry('0.5.0')
        env = self.env | {'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': ''}

        def snapshot(out):
            return {f.relative_to(out): f.read_bytes() for f in out.rglob('*') if f.is_file()}

        for writer, reader, version in ((candidate, future, '0.5.0-rc.1'), (future, candidate, '0.5.0')):
            with self.subTest(version=version):
                out = self.root / version
                base = ['--project', str(self.p), '--output', str(out)]
                init = cli_support.call_script(self.p, writer, 'init', *base, env=env)
                self.assertEqual(init['data']['versions']['rtc'], version)
                self.assertEqual(init['data']['versions']['skill'], version)
                base.extend(['--run', init['run_id']])
                report = ['report', *base, '--locale', 'zh-CN']
                cli_support.call_script(self.p, writer, *report, env=env)
                html = out / 'runs' / init['run_id'] / 'reports/summary.zh-CN.html'
                self.assertIn(f'证据裁决库 v{version}</p>', html.read_text())
                before = snapshot(out)
                cli_support.call_script(self.p, reader, 'status', *base, env=env)
                self.assertTrue(cli_support.call_script(self.p, reader, 'validate', *base, env=env)['data']['valid'])
                self.assertFalse(cli_support.call_script(self.p, reader, *report, env=env)['data']['changed'])
                self.assertEqual(snapshot(out), before)

    def test_legacy_header_and_escaped_recorded_version(self):
        for version, expected in (
                ('0.2.0', 'v0.3'),
                ('0.4.0-rc.1', 'v0.4.0-rc.1'),
                ('0.4.0', 'v0.4.0'),
                ('0.5.0-rc.1', 'v0.5.0-rc.1')):
            with self.subTest(version=version):
                html = report_zh.render_summary(
                    [], {}, metadata={'rtc_version': version})
                self.assertIn(f'证据裁决库 {expected}</p>', html)
        other = report_zh.render_summary([], {}, metadata={'rtc_version': '1.0.0<x>'})
        self.assertIn('1.0.0&lt;x&gt;', other)
        self.assertNotIn('<x>', other)

    def test_localized_detail_returns_to_chinese_summary(self):
        detail = report_zh.render_finding({'id': 'FIND-001'}, {})
        self.assertIn('href="../summary.zh-CN.html">返回总览</a>', detail)
        self.assertIn('href="../summary.html">英文总览</a>', detail)

    def test_zh_report_writes_localized_summary_and_is_valid(self):
        reply = cli_support.call(self.p, 'report', '--locale', 'zh-CN', '--run', self.run_id, env=self.env)
        self.assertEqual(reply['data']['locale'], 'zh-CN')
        run = Path(cli_support.call(self.p, 'status', '--run', self.run_id, env=self.env)['data']['run_dir'])
        zh = (run / 'reports/summary.zh-CN.html').read_text()
        self.assertIn('离线验证报告', zh)
        self.assertIn('lang="zh-CN"', zh)
        self.assertIn('证据裁决库 v0.5.0-rc.1', zh)
        validate = cli_support.call(self.p, 'validate', '--run', self.run_id, env=self.env)
        self.assertTrue(validate['data']['valid'], validate['data'].get('errors'))

    def test_localized_tampering_is_reported(self):
        cli_support.call(self.p, 'report', '--locale', 'zh-CN', '--run', self.run_id, env=self.env)
        run = Path(cli_support.call(self.p, 'status', '--run', self.run_id, env=self.env)['data']['run_dir'])
        (run / 'reports/summary.zh-CN.html').write_text('<html>tampered</html>')
        out = cli_support.call(self.p, 'validate', '--run', self.run_id, code=3, env=self.env)
        self.assertFalse(out['data']['valid'])
        self.assertTrue(any(e['code'] == 'REPORT_ARTIFACT_MISMATCH' for e in out['data']['errors']))

    def test_rendering_is_deterministic_and_does_not_execute(self):
        first = cli_support.call(self.p, 'report', '--locale', 'zh-CN', '--run', self.run_id, env=self.env)
        run = Path(cli_support.call(self.p, 'status', '--run', self.run_id, env=self.env)['data']['run_dir'])
        before = {str(f.relative_to(run)): f.read_bytes() for f in run.rglob('*') if f.is_file()}
        second = cli_support.call(self.p, 'report', '--locale', 'zh-CN', '--run', self.run_id, env=self.env)
        after = {str(f.relative_to(run)): f.read_bytes() for f in run.rglob('*') if f.is_file()}
        self.assertFalse(second['data']['changed'])
        self.assertEqual(before, after)

    def test_html_escapes_titles_and_no_script(self):
        html = report_zh.render_finding({'id': 'FIND-001', 'title': '<script>alert(1)</script>',
                                          'evidence_refs': ['evidence/<x>']}, {'dimensions': {}})
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;', html)


class LocalizedCrashStackReportTests(unittest.TestCase):
    def confirmed_row(self, crash_stack=None):
        row = {
            'id': 'FIND-001',
            'title': 'Sanitizer finding',
            'final_verdict': 'CONFIRMED',
            'confirmation_type': 'DYNAMIC_ONLY',
        }
        if crash_stack is not None:
            row['crash_stack'] = crash_stack
        return row

    def test_summary_and_detail_render_bounded_localized_crash_stack(self):
        crash_stack, _, _ = crash_stack_valid_case(249)
        row = self.confirmed_row(deepcopy(crash_stack))
        pages = {
            'summary': report_zh.render_summary(
                [row], {'total_records': 1},
                metadata={'run_id': 'RUN-001'}),
            'finding': report_zh.render_finding(row, {'dimensions': {}}),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn('Sanitizer 崩溃栈', page)
                self.assertIn(crash_stack['error_text'], page)
                self.assertIn(crash_stack['head_frames'][0], page)
                self.assertIn(crash_stack['tail_frames'][0], page)
                self.assertIn(crash_stack['tail_frames'][-1], page)
                self.assertIn(crash_stack['summary_text'], page)
                self.assertIn('…… 省略 219 帧 ……', page)
                self.assertIn(crash_stack['source_log_ref'], page)
                for span in crash_stack['source_spans']:
                    label = f"{span['part']} {span['start_line']}"
                    if span['end_line'] != span['start_line']:
                        label += f"-{span['end_line']}"
                    self.assertIn(label, page)
                for index in range(20, 239):
                    self.assertNotIn(f'#{index} ', page)
                self.assertNotIn('CALLBACK skip=1', page)
                self.assertIn('white-space:pre-wrap', page)

    def test_hostile_frame_text_is_escaped_in_both_chinese_views(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        crash_stack = deepcopy(crash_stack)
        crash_stack['head_frames'][0] = (
            '    #0 0x0 in <script>alert("x")</script> & `tick`')
        row = self.confirmed_row(crash_stack)
        pages = (
            report_zh.render_summary([row], {'total_records': 1}),
            report_zh.render_finding(row, {'dimensions': {}}),
        )
        for page in pages:
            self.assertNotIn('<script>alert', page)
            self.assertIn(
                '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;', page)
            self.assertIn('&amp; `tick`', page)

    def test_symbolized_stack_shows_issue_type_and_file_lines_in_both_views(self):
        crash_stack, _, _ = crash_stack_v2_case(40)
        row = self.confirmed_row(deepcopy(crash_stack))
        pages = {
            'summary': report_zh.render_summary(
                [row], {'total_records': 1},
                metadata={'run_id': 'RUN-001'}),
            'finding': report_zh.render_finding(row, {'dimensions': {}}),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn('Sanitizer 崩溃栈', page)
                self.assertIn(
                    '问题类型：AddressSanitizer: stack-overflow', page)
                self.assertIn('…… 省略 20 帧 ……', page)
                self.assertIn('符号化 20/20 帧', page)
                for frame in (crash_stack['head_frames']
                              + crash_stack['tail_frames']):
                    index = int(frame.split('#', 1)[1].split(' ', 1)[0])
                    self.assertIn(
                        f'frame_{index} '
                        f'(src/frame_{index:03d}.c:{index + 10})', page)
                self.assertNotIn('#10 ', page)

    def test_rows_without_a_crash_stack_mapping_have_no_section(self):
        for value in (None, 'text', [], 7, {}, {'error_text': 'x'}):
            with self.subTest(crash_stack=value):
                row = self.confirmed_row(value)
                pages = (
                    report_zh.render_summary([row], {'total_records': 1}),
                    report_zh.render_finding(row, {'dimensions': {}}),
                )
                for page in pages:
                    self.assertNotIn('Sanitizer 崩溃栈', page)


def z_attribution_row(record_id, review_state, *, title='归属审查问题', **overrides):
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
    return {
        'id': record_id,
        'title': title,
        'final_verdict': 'CONFIRMED',
        'confirmation_type': 'DYNAMIC_ONLY',
        'attribution': status,
    }


class LocalizedAttributionReviewTests(unittest.TestCase):
    """Static Chinese HTML checks for the independent attribution section."""

    PUBLIC_FIELDS = {
        'review_state', 'current_owner', 'confidence', 'public_basis',
        'public_difference', 'disagreement_fields', 'human_pending',
        'needs_review', 'unresolved', 'stale_reason_codes',
    }

    def pages(self, rows, summary=None):
        rows = list(rows)
        summary = summary if summary is not None else {'total_records': len(rows)}
        return {
            'summary': report_zh.render_summary(
                rows, summary, metadata={'run_id': 'RUN-001'}),
            'finding': report_zh.render_finding(rows[0], {'dimensions': {}}),
        }

    def six_state_rows(self):
        return [
            z_attribution_row(
                'FIND-001', 'AGREED', current_owner='TARGET',
                confidence='HIGH', public_basis='已批准的公开依据。'),
            z_attribution_row(
                'FIND-002', 'ATTRIBUTION_CONFLICT',
                current_owner='SANITIZER', confidence='HIGH',
                public_basis='隐藏的冲突依据。',
                public_difference='已批准的公开分歧。',
                disagreement_fields=['owner', 'confidence'],
                human_pending=True),
            z_attribution_row(
                'FIND-003', 'ADJUDICATED', current_owner='HARNESS',
                public_basis='已批准的人工裁定依据。',
                public_difference='已批准的公开分歧。',
                disagreement_fields=['owner']),
            z_attribution_row(
                'FIND-004', 'UNDETERMINED',
                current_owner='UNDETERMINED', confidence='LOW',
                public_basis='双方均无法确定责任归属。', unresolved=True),
            z_attribution_row(
                'FIND-005', 'STALE', current_owner='TARGET',
                confidence='HIGH', public_basis='隐藏的过期依据。',
                public_difference='隐藏的过旧分歧。',
                disagreement_fields=['owner'], needs_review=True,
                stale_reason_codes=[
                    'MATERIALS_CHANGED', 'INDEXED_RECORD_MISSING']),
            z_attribution_row(
                'FIND-006', 'PENDING', current_owner='TARGET',
                confidence='MEDIUM', public_basis='隐藏的待审依据。',
                public_difference='隐藏的待审分歧。',
                disagreement_fields=['public_basis'], needs_review=True),
        ]

    def test_rows_without_attribution_have_no_section_in_either_page(self):
        for value in (None, '', 'text', [], 7, {},
                      {'review_state': 'NOT_A_STATE'}):
            with self.subTest(attribution=value):
                row = {'id': 'FIND-001', 'title': '无归属审查'}
                if value is not None:
                    row['attribution'] = value
                for name, page in self.pages([row]).items():
                    with self.subTest(page=name):
                        self.assertNotIn('崩溃归属审查', page)
                        self.assertNotIn('attribution-review', page)

    def test_six_review_states_render_escaped_in_summary_and_detail_pages(self):
        rows = self.six_state_rows()
        pages = self.pages(rows)
        self.assertEqual(pages['summary'].count('<h4>崩溃归属审查</h4>'), 6)
        expectations = {
            'FIND-001': ('已一致（AGREED）', '目标程序（TARGET）',
                         '高（HIGH）', '已批准的公开依据。'),
            'FIND-002': ('存在归属争议（ATTRIBUTION_CONFLICT）', '不可用',
                         '不可用', '已批准的公开分歧。'),
            'FIND-003': ('已人工裁定（ADJUDICATED）', '测试框架（HARNESS）',
                         '不可用', '已批准的人工裁定依据。'),
            'FIND-004': ('无法确定（UNDETERMINED）',
                         '无法确定（UNDETERMINED）', '低（LOW）',
                         '双方均无法确定责任归属。'),
            'FIND-005': ('已过期（STALE）', '不可用', '不可用'),
            'FIND-006': ('待对照（PENDING）', '不可用', '不可用'),
        }
        for row_id, values in expectations.items():
            for page_name, page in pages.items():
                # The detail page only contains the first row; check each row
                # on the summary and the matching standalone detail page.
                if page_name == 'finding' and row_id != 'FIND-001':
                    continue
                with self.subTest(row=row_id, page=page_name):
                    if page_name == 'summary':
                        start = page.index(f'<section id="{row_id}">')
                        end = page.find('<section id="', start + 1)
                        section = page[start:end if end != -1 else None]
                    else:
                        section = page
                    self.assertIn('崩溃归属审查', section)
                    for value in values:
                        self.assertIn(value, section)
                    for forbidden in ('undefined', 'None', 'PRIVATE_', '隐藏的'):
                        self.assertNotIn(forbidden, section)
        # Each standalone detail page shows the same public section.
        for row in rows:
            detail = report_zh.render_finding(row, {'dimensions': {}})
            self.assertIn('崩溃归属审查', detail)
            self.assertEqual(detail.count('<h4>崩溃归属审查</h4>'), 1)
        agreed = pages['summary'].split('<section id="FIND-001">', 1)[1].split(
            '</section>', 1)[0]
        self.assertIn('<th scope="row">公开分歧</th><td>无</td>', agreed)
        self.assertIn('<th scope="row">分歧字段</th><td>无</td>', agreed)
        self.assertIn('<th scope="row">待人工裁定</th><td>否</td>', agreed)
        self.assertIn('<th scope="row">需要复核</th><td>否</td>', agreed)
        self.assertIn('<th scope="row">尚未解决</th><td>否</td>', agreed)
        self.assertIn('<th scope="row">过期原因码</th><td>无</td>', agreed)
        adjudicated = pages['summary'].split(
            '<section id="FIND-003">', 1)[1].split('</section>', 1)[0]
        self.assertIn('已批准的人工裁定依据。', adjudicated)
        self.assertIn('责任归属（owner）', adjudicated)
        stale = pages['summary'].split('<section id="FIND-005">', 1)[1].split(
            '</section>', 1)[0]
        self.assertIn('<th scope="row">需要复核</th><td>是</td>', stale)
        self.assertIn('索引记录缺失（INDEXED_RECORD_MISSING）', stale)
        self.assertIn('材料已变化（MATERIALS_CHANGED）', stale)
        self.assertNotIn('目标程序', stale)
        self.assertNotIn('已过期依据', stale)
        pending = pages['summary'].split('<section id="FIND-006">', 1)[1].split(
            '</section>', 1)[0]
        self.assertIn('<th scope="row">需要复核</th><td>是</td>', pending)
        self.assertIn('<th scope="row">当前责任归属</th><td>不可用</td>', pending)
        self.assertNotIn('隐藏的待审依据', pending)
        conflict = pages['summary'].split(
            '<section id="FIND-002">', 1)[1].split('</section>', 1)[0]
        self.assertIn('已批准的公开分歧。', conflict)
        self.assertIn('责任归属（owner）、置信度（confidence）', conflict)
        self.assertIn('<th scope="row">待人工裁定</th><td>是</td>', conflict)
        self.assertIn('<th scope="row">需要复核</th><td>否</td>', conflict)
        self.assertNotIn('SANITIZER', conflict)
        undetermined = pages['summary'].split(
            '<section id="FIND-004">', 1)[1].split('</section>', 1)[0]
        self.assertIn('<th scope="row">尚未解决</th><td>是</td>', undetermined)
        self.assertIn('无法确定（UNDETERMINED）', undetermined)

    def test_attribution_follows_crash_stack_and_works_without_excerpt(self):
        crash_stack, _, _ = crash_stack_valid_case(10)
        row = z_attribution_row(
            'FIND-001', 'AGREED', current_owner='TARGET',
            confidence='HIGH', public_basis='无摘录也显示公开依据。')
        row['crash_stack'] = deepcopy(crash_stack)
        pages = self.pages([row])
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertGreater(page.index('崩溃归属审查'),
                                   page.index('Sanitizer 崩溃栈'))
                self.assertIn('无摘录也显示公开依据。', page)
        bare = z_attribution_row(
            'FIND-002', 'AGREED', current_owner='TARGET',
            confidence='HIGH', public_basis='没有摘录仍保留摘要。')
        bare_pages = self.pages([bare])
        for name, page in bare_pages.items():
            with self.subTest(bare_page=name):
                self.assertIn('崩溃归属审查', page)
                self.assertIn('没有摘录仍保留摘要。', page)
                self.assertNotIn('Sanitizer 崩溃栈', page)

    def test_hostile_attribution_text_is_escaped_on_both_chinese_pages(self):
        hostile = ('<script>alert("x")</script> & `tick`\n'
                   "second 'single' line </script>")
        agreed = z_attribution_row(
            'FIND-001', 'AGREED', current_owner='TARGET',
            confidence='HIGH', public_basis=hostile)
        conflict = z_attribution_row(
            'FIND-002', 'ATTRIBUTION_CONFLICT', public_difference=hostile,
            disagreement_fields=['public_basis'], human_pending=True)
        pages = {
            'summary': report_zh.render_summary(
                [agreed, conflict], {'total_records': 2}),
            'agreed_finding': report_zh.render_finding(
                agreed, {'dimensions': {}}),
            'conflict_finding': report_zh.render_finding(
                conflict, {'dimensions': {}}),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertNotIn('<script>alert', page)
                self.assertNotIn('</script>', page)
                self.assertEqual(page.count('<script'), 0)
                self.assertIn(
                    '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
                    page)
                self.assertIn('&lt;/script&gt;', page)
                self.assertIn('&amp; `tick`', page)
                self.assertIn('&#x27;single&#x27;', page)
                self.assertIn('second &#x27;single&#x27; line', page)

    def test_private_attribution_fields_are_never_rendered_in_chinese_pages(self):
        row = z_attribution_row(
            'FIND-001', 'ADJUDICATED', current_owner='HARNESS',
            public_basis='已批准的人工裁定依据。',
            public_difference='已批准的公开分歧。',
            disagreement_fields=['owner'])
        row['attribution'].update({
            'private_reason': 'PRIVATE_SENTINEL 私有理由',
            'actor': 'PRIVATE_SENTINEL actor',
            'history': [{'rationale': 'PRIVATE_SENTINEL history'}],
            'adjudication_ref': {'id': 'PRIVATE_SENTINEL record'},
            'comparison_ref': {'id': 'PRIVATE_SENTINEL comparison'},
            'dependencies': [{'id': 'PRIVATE_SENTINEL dependency'}],
            'nested': {'private_reason': 'PRIVATE_SENTINEL nested'},
            'raw_log': 'PRIVATE_SENTINEL full log',
        })
        row['private_reason'] = 'PRIVATE_SENTINEL top-level'
        for name, page in self.pages([row]).items():
            with self.subTest(page=name):
                self.assertNotIn('PRIVATE_SENTINEL', page)
                self.assertNotIn('private_reason', page)
                self.assertIn('已批准的人工裁定依据。', page)

    def test_chinese_summary_counts_use_all_rows_and_ignore_order(self):
        rows = [
            z_attribution_row('FIND-001', 'AGREED', current_owner='TARGET',
                              confidence='HIGH'),
            z_attribution_row('FIND-004', 'ATTRIBUTION_CONFLICT',
                              human_pending=True),
            z_attribution_row('FIND-002', 'ATTRIBUTION_CONFLICT',
                              human_pending=True),
            z_attribution_row('FIND-003', 'STALE', needs_review=True,
                              stale_reason_codes=['MATERIALS_CHANGED']),
            z_attribution_row('FIND-005', 'PENDING', needs_review=True),
            z_attribution_row('FIND-006', 'ADJUDICATED',
                              current_owner='TARGET',
                              public_basis='最终公开依据。'),
            {'id': 'FIND-007', 'title': '无归属记录'},
            {'id': 'FIND-008', 'title': '损坏归属记录',
             'attribution': {'review_state': 'BAD'}},
        ]
        for order, ordered in (('forward', rows), ('reverse', rows[::-1])):
            with self.subTest(order=order):
                # Deliberately pass a misleading summary total: attribution
                # counts come from the complete row array.
                page = report_zh.render_summary(
                    ordered, {'total_records': 0},
                    metadata={'run_id': 'RUN-001'})
                self.assertIn(
                    '<tr><th>待裁定归属冲突</th><td>2</td></tr>', page)
                self.assertIn(
                    '<tr><th>待裁定问题编号</th>'
                    '<td>FIND-002, FIND-004</td></tr>', page)
                self.assertIn(
                    '<tr><th>其他归属待复核</th><td>2</td></tr>', page)
        empty = report_zh.render_summary([], {'total_records': 0})
        self.assertIn('<tr><th>待裁定归属冲突</th><td>0</td></tr>', empty)
        self.assertIn('<tr><th>待裁定问题编号</th><td>无</td></tr>', empty)
        self.assertIn('<tr><th>其他归属待复核</th><td>0</td></tr>', empty)

    def test_hostile_pending_id_is_escaped_in_chinese_summary_header(self):
        hostile_id = 'FIND-<script>alert("id")</script>`x`'
        row = z_attribution_row(
            hostile_id, 'ATTRIBUTION_CONFLICT', human_pending=True)
        page = report_zh.render_summary([row], {'total_records': 1})
        self.assertNotIn('<script>alert("id")', page)
        self.assertNotIn('<script', page)
        self.assertIn(
            'FIND-&lt;script&gt;alert(&quot;id&quot;)&lt;/script&gt;`x`',
            page)


class LocalizedReportRollbackTests(ResumeCliTestCase):
    def _two_finding_report(self):
        run_dir = self.init_with_findings(2)
        for finding_id in ('FIND-001', 'FIND-002'):
            self.archive_static(finding_id)
            self.archive_dynamic(finding_id)
            self.assertEqual(
                self.call('verdict', finding_id)['data']['status'], 'FINAL')
        self.assertTrue(self.call('report')['success'])
        self.assertTrue(self.call('validate')['data']['valid'])
        return run_dir

    def _report(self, locale):
        return cli_reports.report_run(
            project=str(self.project), run_id=self.run_dir.name,
            environ=self.env, locale=locale)

    def test_second_localized_page_write_failure_restores_whole_tree(self):
        run_dir = self._two_finding_report()
        before = self.tree_hashes(self.workspace)
        original = cli_reports._write_regular

        def fail_second_page(path, data):
            if Path(path).name == 'FIND-002.html':
                raise OSError('injected second localized page failure')
            return original(path, data)

        with mock.patch.object(
                cli_reports, '_write_regular', side_effect=fail_second_page):
            with self.assertRaises(OSError):
                self._report('zh-CN')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertFalse((run_dir / 'reports/summary.zh-CN.html').exists())
        self.assertFalse((run_dir / 'reports/findings').exists())

    def test_state_save_failure_after_localized_write_restores_whole_tree(self):
        self._two_finding_report()
        before = self.tree_hashes(self.workspace)
        original_save = cli_reports.state.save

        def fail_after_save(path, value):
            result = original_save(path, value)
            if Path(path).name == 'state.json':
                raise OSError('injected localized state save failure')
            return result

        with mock.patch.object(
                cli_reports.state, 'save', side_effect=fail_after_save):
            with self.assertRaises(OSError):
                self._report('zh-CN')
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_locale_switch_removes_only_managed_pages_and_keeps_user_files(self):
        run_dir = self._two_finding_report()
        self._report('zh-CN')
        self.assertTrue(self.call('validate')['data']['valid'])
        zh_summary = run_dir / 'reports/summary.zh-CN.html'
        zh_detail = run_dir / 'reports/findings/FIND-001.html'
        self.assertTrue(zh_summary.is_file())
        self.assertTrue(zh_detail.is_file())
        user_detail = run_dir / 'reports/findings/USER.html'
        user_note = run_dir / 'reports/user-note.txt'
        user_detail.write_text('<html>user detail</html>', encoding='utf-8')
        user_note.write_text('user note', encoding='utf-8')
        # A failed English switch must restore old managed pages and leave the
        # user files untouched as well.
        before = self.tree_hashes(self.workspace)
        original = cli_reports._write_regular

        def fail_manifest(path, data):
            if Path(path).name == 'manifest.json':
                raise OSError('injected manifest write failure')
            return original(path, data)

        with mock.patch.object(
                cli_reports, '_write_regular', side_effect=fail_manifest):
            with self.assertRaises(OSError):
                self._report('en')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertTrue(zh_summary.is_file())
        self.assertTrue(zh_detail.is_file())
        self._report('en')
        self.assertFalse(zh_summary.exists())
        self.assertFalse(zh_detail.exists())
        self.assertEqual(user_detail.read_text(encoding='utf-8'),
                         '<html>user detail</html>')
        self.assertEqual(user_note.read_text(encoding='utf-8'), 'user note')
        self.assertTrue(self.call('validate')['data']['valid'])
        self._report('zh-CN')
        self.assertEqual(user_detail.read_text(encoding='utf-8'),
                         '<html>user detail</html>')
        self.assertEqual(user_note.read_text(encoding='utf-8'), 'user note')

    def test_tampered_old_manifest_cannot_authorize_deleting_user_file(self):
        run_dir = self._two_finding_report()
        self._report('zh-CN')
        self.assertTrue(self.call('validate')['data']['valid'])
        user_detail = run_dir / 'reports/findings/USER.html'
        payload = b'<html>user-owned detail</html>'
        user_detail.write_bytes(payload)
        manifest_path = run_dir / 'reports/manifest.json'
        manifest = self.read_json(manifest_path)
        manifest['localized_artifacts']['reports/findings/USER.html'] = {
            'sha256': hashlib.sha256(payload).hexdigest(),
            'size': len(payload),
        }
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        self._report('en')
        self.assertEqual(user_detail.read_bytes(), payload)
        self.assertTrue((run_dir / 'reports/summary.zh-CN.html').is_file())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_localized_template_change_marks_summary_and_detail_stale(self):
        run_dir = self._two_finding_report()
        self._report('zh-CN')
        with mock.patch.object(
                report_zh, 'render_summary',
                return_value='changed zh summary template'), \
                mock.patch.object(
                    report_zh, 'render_finding',
                    return_value='changed zh detail template'):
            result = cli_reports.validate_run(
                project=str(self.project), run_id=self.run_dir.name,
                environ=self.env)
        self.assertFalse(result['valid'])
        stale = [item for item in result['errors']
                 if item.get('code') == 'REPORT_STALE']
        paths = {item.get('path') for item in stale}
        self.assertIn('reports/summary.zh-CN.html', paths)
        self.assertTrue(any(
            isinstance(path, str)
            and path.startswith('reports/findings/')
            and path.endswith('.html') for path in paths))

    def test_nonempty_multiline_finding_zh_report_is_fresh(self):
        self.init_with_findings(
            1, titles=('first line\nsecond line',),
            descriptions=('description line one\ndescription line two',))
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        self.assertEqual(
            self.call('verdict', 'FIND-001')['data']['status'], 'FINAL')
        self.assertTrue(self.call('report', '--locale', 'zh-CN')['success'])
        self.assertTrue(self.call('validate')['data']['valid'])


if __name__ == '__main__':
    unittest.main()

"""Task 10–12 tests: dimensions, Chinese render, localization digest checks."""
import json
import hashlib
import os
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

    def test_zh_report_writes_localized_summary_and_is_valid(self):
        reply = cli_support.call(self.p, 'report', '--locale', 'zh-CN', '--run', self.run_id, env=self.env)
        self.assertEqual(reply['data']['locale'], 'zh-CN')
        run = Path(cli_support.call(self.p, 'status', '--run', self.run_id, env=self.env)['data']['run_dir'])
        zh = (run / 'reports/summary.zh-CN.html').read_text()
        self.assertIn('离线验证报告', zh)
        self.assertIn('lang="zh-CN"', zh)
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

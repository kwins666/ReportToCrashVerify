"""Task 10–12 tests: dimensions, Chinese render, localization digest checks."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

import cli_support
import dimensions
import report_zh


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


if __name__ == '__main__':
    unittest.main()

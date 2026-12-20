"""v0.3 integration acceptance in temporary directories (offline only)."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

import cli_support


class V03AcceptanceTests(unittest.TestCase):
    def test_offline_flow_has_no_docker_or_controller_dependency(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); p = root / 'project'; p.mkdir(); home = root / 'home'; home.mkdir()
            env = dict(os.environ); env['HOME'] = str(home)
            init = cli_support.call(p, 'init', env=env)
            run = init['run_id']
            plan = cli_support.call(p, 'plan', '--profile', 'standard', '--run', run, code=3, env=env)
            self.assertFalse(plan['success'])
            self.assertEqual(plan['errors'][0]['code'], 'MISSING_MATERIAL')
            self.assertIn('gaps', plan['data'])
            report = cli_support.call(p, 'report', '--locale', 'zh-CN', '--run', run, env=env)
            self.assertTrue(report['data']['complete'])
            self.assertEqual(report['data']['row_count'], 0)
            self.assertTrue(cli_support.call(p, 'validate', '--run', run, env=env)['data']['valid'])
            execute = cli_support.call(p, 'execute', '--plan-id', 'a' * 64, '--finding-id', 'FIND-001', '--run', run, code=3, env=env)
            self.assertFalse(execute['data'].get('executed', False))
            status = cli_support.call(p, 'status', '--run', run, env=env)
            self.assertEqual(status['run_id'], run)
            self.assertEqual(status['data']['counts']['findings'], 0)
            self.assertEqual(status['data']['project']['id'], json.loads(
                (Path(status['data']['run_dir']) / 'metadata.json').read_text())['project']['id'])

    def test_legacy_english_report_is_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); p = root / 'p'; p.mkdir(); h = root / 'h'; h.mkdir()
            env = dict(os.environ); env['HOME'] = str(h)
            run = cli_support.call(p, 'init', env=env)['run_id']
            reply = cli_support.call(p, 'report', '--run', run, env=env)
            self.assertEqual(reply['data']['locale'], 'en')
            self.assertEqual(reply['data']['localized_artifacts'], [])


if __name__ == '__main__':
    unittest.main()

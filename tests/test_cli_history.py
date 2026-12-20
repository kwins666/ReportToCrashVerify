"""Task 9 history isolation tests (offline CLI subprocess only)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import cli_history
import cli_support


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / 'project'; self.project.mkdir()
        self.home = self.root / 'home'; self.home.mkdir()
        self.env = dict(os.environ); self.env['HOME'] = str(self.home)
        reply = cli_support.call(self.project, 'init', env=self.env)
        self.run_id = reply['run_id']
        self.record = {
            'schema_version': 1, 'id': 'hist-001', 'source': 'curl-8.4.0', 'version': '8.4.0',
            'environment': 'ubuntu-22.04-gcc12', 'configuration': {'sanitizer': 'asan'},
            'kind': 'CI_TEST', 'status': 'PASSED', 'summary': 'historical CI passed',
            'refs': ['archived://ci/123'],
        }
        self.file = self.root / 'history.json'
        self.file.write_text(json.dumps(self.record))

    def test_import_list_idempotent_and_does_not_touch_state(self):
        before = (Path(cli_support.call(self.project, 'status', env=self.env)['data']['run_dir']) / 'state.json').read_bytes()
        first = cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, env=self.env)
        self.assertTrue(first['data']['changed'])
        again = cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, env=self.env)
        self.assertFalse(again['data']['changed'])
        self.assertTrue(again['data']['idempotent'])
        run = Path(cli_support.call(self.project, 'status', env=self.env)['data']['run_dir'])
        self.assertEqual((run / 'state.json').read_bytes(), before)
        listed = cli_support.call(self.project, 'history', 'list', '--run', self.run_id, env=self.env)
        self.assertEqual(listed['data']['records'][0]['id'], 'hist-001')

    def test_conflicting_same_id_is_state_conflict(self):
        cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, env=self.env)
        self.record['status'] = 'FAILED'
        self.file.write_text(json.dumps(self.record))
        out = cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, code=3, env=self.env)
        self.assertEqual(out['errors'][0]['code'], 'STATE_CONFLICT')

    def test_missing_version_or_unknown_fields_rejected(self):
        self.record['version'] = None
        self.file.write_text(json.dumps(self.record))
        out = cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, code=2, env=self.env)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.record['version'] = '8.4.0'; self.record['command'] = 'rm -rf /'
        self.file.write_text(json.dumps(self.record))
        out = cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, code=2, env=self.env)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_comparable_requires_matching_source_version_environment_config(self):
        self.assertTrue(cli_history.comparable(self.record, source_sha256='curl-8.4.0', version='8.4.0', environment='ubuntu-22.04-gcc12', configuration={'sanitizer': 'asan'})['comparable'])
        result = cli_history.comparable(self.record, source_sha256='other', version='8.3.0')
        self.assertFalse(result['comparable'])
        self.assertIn('SOURCE_DIFFERENT', result['reasons'])

    def test_tampered_history_index_fails_validate(self):
        cli_support.call(self.project, 'history', 'import', '--file', str(self.file), '--run', self.run_id, env=self.env)
        run = Path(cli_support.call(self.project, 'status', env=self.env)['data']['run_dir'])
        index = json.loads((run / 'history.json').read_text())
        digest = index['records']['hist-001']['digest']
        record = json.loads((run / 'history' / (digest + '.json')).read_text())
        record['status'] = 'PASSED'; record['source'] = 'other'
        (run / 'history' / (digest + '.json')).write_text(json.dumps(record))
        out = cli_support.call(self.project, 'validate', '--run', self.run_id, code=3, env=self.env)
        self.assertIn('HISTORY_RECORD_INVALID', json.dumps(out))


if __name__ == '__main__':
    unittest.main()

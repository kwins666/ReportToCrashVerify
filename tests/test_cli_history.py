"""Task 9 history isolation tests (offline CLI subprocess only)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import cli_history
import cli_support
import cli_reports
import state
from test_cli_resume import ResumeCliTestCase
from observations import record_observation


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

class HistoryBindingContractTests(ResumeCliTestCase):
    @staticmethod
    def _record(record_id, *, version='v1'):
        return {
            'schema_version': 1, 'id': record_id, 'source': 'curl-8.4.0',
            'version': version, 'environment': 'ubuntu-22.04-gcc12',
            'configuration': {'sanitizer': 'asan'}, 'kind': 'CI_TEST',
            'status': 'PASSED', 'summary': 'historical CI for ' + record_id,
            'refs': ['archived://ci/' + record_id],
        }

    def _import(self, record):
        path = self.root / (record['id'] + '.json')
        path.write_text(json.dumps(record), encoding='utf-8')
        return self.call('history', 'import', '--file', str(path),
                         '--run', self.run_dir.name)

    def _bind(self, record_id, finding_id, basis):
        return self.call(
            'history', 'bind', '--record-id', record_id,
            '--finding-id', finding_id, '--basis', basis,
            '--run', self.run_dir.name)

    def test_import_and_binding_one_finding_does_not_stale_the_other(self):
        run_dir = self.init_with_findings(2)
        for finding_id in ('FIND-001', 'FIND-002'):
            self.archive_static(finding_id)
            self.archive_dynamic(finding_id)
        self._import(self._record('hist-a'))
        self._import(self._record('hist-b'))
        first_bind = self._bind('hist-a', 'FIND-001', 'STATIC-001')
        self.assertTrue(first_bind['data']['changed'])
        self.assertTrue(first_bind['data']['comparable'])
        again = self._bind('hist-a', 'FIND-001', 'STATIC-001')
        self.assertFalse(again['data']['changed'])
        self.assertTrue(again['data']['idempotent'])

        first = self.call('verdict', 'FIND-001')
        second = self.call('verdict', 'FIND-002')
        self.assertEqual(first['data']['status'], 'FINAL')
        self.assertEqual(second['data']['status'], 'FINAL')
        self.assertTrue(self.call('validate')['data']['valid'])
        one = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        two = self.read_json(run_dir / 'findings/FIND-002/verdict.json')
        self.assertEqual(one['extensions']['history_binding']['record_ids'],
                         ['hist-a'])
        self.assertEqual(two['extensions']['history_binding']['record_ids'], [])
        self.assertIsNone(
            two['extensions']['history_binding']['history_digest'])
        self.assertIsNotNone(
            one['extensions']['history_binding']['history_digest'])
        one_bytes = (run_dir / 'findings/FIND-001/verdict.json').read_bytes()
        two_bytes = (run_dir / 'findings/FIND-002/verdict.json').read_bytes()

        # A third record with no dependency affects neither verdict.
        self._import(self._record('hist-unrelated'))
        self.assertTrue(self.call('validate')['data']['valid'])
        self.assertEqual(
            (run_dir / 'findings/FIND-001/verdict.json').read_bytes(), one_bytes)
        self.assertEqual(
            (run_dir / 'findings/FIND-002/verdict.json').read_bytes(), two_bytes)

        # Newly binding hist-b to FIND-002 only invalidates that verdict.
        bound = self._bind('hist-b', 'FIND-002', 'DYNAMIC-002')
        self.assertTrue(bound['data']['changed'])
        stale = self.call('validate', code=3)
        errors = stale['data']['errors']
        self.assertTrue(errors)
        self.assertEqual({item.get('finding_id') for item in errors},
                         {'FIND-002'})
        self.assertIn('VERDICT_HISTORY_CHANGED',
                      [item.get('code') for item in errors])
        self.assertEqual(
            (run_dir / 'findings/FIND-001/verdict.json').read_bytes(), one_bytes)
        self.assertTrue(self.call('verdict', 'FIND-002')['success'])
        self.assertTrue(self.call('validate')['data']['valid'])
        self.assertTrue(self.call('report')['success'])
        rows = self.read_json(run_dir / 'reports/summary.json')['rows']
        dimensions = cli_reports._localized_dimensions(run_dir, rows)
        self.assertEqual(
            dimensions['FIND-001']['dimensions']['historical_evidence'],
            {'status': 'AVAILABLE', 'count': 1})
        self.assertEqual(
            dimensions['FIND-002']['dimensions']['historical_evidence'],
            {'status': 'AVAILABLE', 'count': 1})
        self.assertEqual(
            cli_history.verdict_history_binding(
                run_dir, 'FIND-001', 'v1')['record_ids'], ['hist-a'])
        self.assertEqual(
            cli_history.verdict_history_binding(
                run_dir, 'FIND-002', 'v1')['record_ids'], ['hist-b'])

    def _bound_fixture(self):
        run_dir = self.init_with_finding()
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        self._import(self._record('hist-001'))
        self.assertTrue(self._bind('hist-001', 'FIND-001', 'STATIC-001')['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'], 'FINAL')
        self.assertTrue(self.call('validate')['data']['valid'])
        return run_dir

    def test_corrupt_or_dangling_binding_is_never_treated_as_empty(self):
        run_dir = self._bound_fixture()
        path = run_dir / 'history-bindings.json'
        original = path.read_text(encoding='utf-8')
        before_verdict = (
            run_dir / 'findings/FIND-001/verdict.json').read_bytes()
        document = json.loads(original)
        for field, value in (
                ('record_digest', '0' * 64),
                ('summary_sha256', '0' * 64),
                ('run_id', 'another-run')):
            with self.subTest(field=field):
                changed = json.loads(original)
                changed['bindings'][0][field] = value
                path.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaises(Exception) as caught:
                    cli_history.verdict_history_binding(
                        run_dir, 'FIND-001', 'v1')
                self.assertEqual(getattr(caught.exception, 'code', None),
                                 'STATE_CONFLICT')
                stale = self.call('validate', code=3)
                self.assertIn('HISTORY_BINDING_INVALID',
                              [item.get('code') for item in stale['data']['errors']])
                path.write_text(original, encoding='utf-8')
        changed = json.loads(original)
        changed['bindings'][0]['basis'] = ['STATIC-999']
        path.write_text(json.dumps(changed), encoding='utf-8')
        stale = self.call('validate', code=3)
        self.assertIn('HISTORY_BINDING_INVALID',
                      [item.get('code') for item in stale['data']['errors']])
        path.write_text('{not-json', encoding='utf-8')
        broken = self.call('validate', code=3)
        self.assertIn('HISTORY_BINDING_INVALID',
                      [item.get('code') for item in broken['data']['errors']])
        path.write_text('null', encoding='utf-8')
        broken_null = self.call('validate', code=3)
        self.assertIn('HISTORY_BINDING_INVALID',
                      [item.get('code') for item in broken_null['data']['errors']])
        rejected = self.call('verdict', 'FIND-001', code=3)
        self.assertFalse(rejected['success'])
        self.assertEqual(
            (run_dir / 'findings/FIND-001/verdict.json').read_bytes(),
            before_verdict)
        self.assertEqual(path.read_text(encoding='utf-8'), 'null')
        path.write_text(original, encoding='utf-8')
        self.assertTrue(path.exists())

    def test_incomparable_metadata_is_not_used_in_dependency_digest(self):
        run_dir = self._bound_fixture()
        path = run_dir / 'history-bindings.json'
        original = json.loads(path.read_text(encoding='utf-8'))
        cases = (
            ('version', 'v2', 'VERSION_DIFFERENT'),
            ('source', 'other-source', 'SOURCE_DIFFERENT'),
            ('environment', 'other-environment', 'ENVIRONMENT_DIFFERENT'),
            ('configuration', {'sanitizer': 'ubsan'},
             'CONFIGURATION_DIFFERENT'),
        )
        for field, value, reason in cases:
            with self.subTest(field=field):
                changed = json.loads(json.dumps(original))
                changed['bindings'][0][field] = value
                path.write_text(json.dumps(changed), encoding='utf-8')
                selected, evaluations = cli_history._selected_dependencies(
                    run_dir, 'FIND-001', 'v1')
                self.assertEqual(selected, [])
                self.assertFalse(evaluations[0]['comparable'])
                self.assertIn(reason, evaluations[0]['reasons'])
                stale = self.call('validate', code=3)
                codes = [item.get('code') for item in stale['data']['errors']]
                self.assertIn('VERDICT_HISTORY_CHANGED', codes)
                self.assertNotIn('HISTORY_BINDING_INVALID', codes)
        path.write_text(json.dumps(original), encoding='utf-8')
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_independent_review_evidence_is_a_valid_basis(self):
        run_dir = self.init_with_finding()
        self.archive_static('FIND-001')
        conflict = record_observation(
            'COMPLETED', 1, 'COMPLETED', False, True)
        self.archive_dynamic(observation=conflict, coverage='uncovered')
        review = self.review_record(gaps=['need review'])
        self.assertEqual(self.evidence(review)['data']['review_count'], 1)
        self.assertEqual(
            self.call('verdict', 'FIND-001')['data']['status'], 'FINAL')
        judge_evidence = (self.read_state()['findings']['FIND-001']['stages']
                          ['judge']['evidence'])
        self.assertEqual(judge_evidence['review_record_ids'], ['REVIEW-001'])
        self._import(self._record('hist-review'))
        bound = self._bind('hist-review', 'FIND-001', 'REVIEW-001')
        self.assertTrue(bound['success'], bound.get('errors'))
        self.assertTrue(bound['data']['changed'])
        self.assertTrue(bound['data']['comparable'])
        self.assertEqual(
            cli_history.verdict_history_binding(
                run_dir, 'FIND-001', 'v1')['record_ids'], ['hist-review'])

    def test_fabricated_basis_without_a_real_archive_is_rejected(self):
        run_dir = self.init_with_finding()
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        self._import(self._record('hist-fake-basis'))
        state_path = run_dir / 'state.json'
        doc = self.read_state()
        doc['findings']['FIND-001']['stages']['static']['history'].append(
            {'record_id': 'STATIC-999'})
        state.save(state_path, doc)
        rejected = self.call(
            'history', 'bind', '--record-id', 'hist-fake-basis',
            '--finding-id', 'FIND-001', '--basis', 'STATIC-999',
            '--run', self.run_dir.name, code=2)
        self.assertFalse(rejected['success'])
        self.assertEqual(rejected['errors'][0]['code'], 'BAD_ARGUMENTS')


if __name__ == '__main__':
    unittest.main()

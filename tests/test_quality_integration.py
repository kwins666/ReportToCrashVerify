"""End-to-end DQM v1 contract, policy pinning, gate and projection tests."""

import hashlib
import json
from pathlib import Path

from observations import record_observation
from test_cli_review import ReviewCliTestCase


def digest(data):
    return hashlib.sha256(data).hexdigest()


class QualityGateTests(ReviewCliTestCase):
    def init_trial(self, *, policy=True):
        args = ('init', '--quality-policy', 'dqm-v1') if policy else ('init',)
        reply = self.call(*args)
        self.run_dir = Path(reply['data']['run_dir'])
        self.write_text('report.json', json.dumps(
            {'issues': [{'description': 'Synthetic quality fixture.'}]}))
        mapping = [{'pointer': '/issues/0/description', 'path': 'src/x.c',
                    'start_line': 1, 'type': 'CWE-1', 'version': 'v1'}]
        imported = self.call('import', '--format', 'json', '--file',
                             'report.json', '--mapping', json.dumps(mapping))
        self.assertEqual(imported['data']['total'], 1)
        self.write_input('logs/run.txt', 'synthetic log\n')
        self.write_input('static/notes.txt', 'synthetic static note\n')
        self.write_input('driver/synthetic.c',
                         '/* harmless test driver fixture */\n')
        self.write_input('scope/version.txt', 'synthetic version binding\n')
        self.write_input('quality/note.txt', 'synthetic quality basis\n')

    def add_quality(self, record, *, status='PASS', role='IN_SCOPE',
                    observation_overrides=None, bundle=False, zero_note=False):
        driver = b'/* harmless test driver fixture */\n'
        self.write_input('driver/harness.py', '# synthetic harness\n')
        eng_ref = 'quality/engineering.json'
        items = []
        for i in range(1, 7):
            items.append({'id': f'Q{i:02}', 'status': status,
                          'refs': ['driver/synthetic.c'],
                          'reason': 'Synthetic engineering finding.'})
        opinion = {'schema_version': 1, 'policy': 'dqm-v1',
                   'finding_id': 'FIND-001', 'version': 'v1',
                   'driver_ref': 'driver/synthetic.c',
                   'driver_sha256': digest(driver), 'items': items}
        if zero_note:
            items[0]['zero_byte_refs'] = ['logs/empty-build.log']
        if bundle:
            opinion['driver_files'] = [
                {'ref': 'driver/harness.py',
                 'sha256': digest(b'# synthetic harness\n')},
                {'ref': 'driver/synthetic.c', 'sha256': digest(driver)},
            ]
        raw = json.dumps(opinion).encode('utf-8')
        self.write_input(eng_ref, raw)
        observations = []
        overrides = observation_overrides or {}
        for i in (7, 8, 9, 10, 11, 12, 13, 14, 15):
            qid = f'Q{i:02}'
            observations.append({'id': qid, 'status': overrides.get(qid, 'PASS'),
                                 'refs': ['logs/run.txt'],
                                 'reason': 'Synthetic experiment finding.'})
        record['refs'] = list(record['refs']) + [
            'driver/synthetic.c', eng_ref, 'scope/version.txt']
        if bundle:
            record['refs'].append('driver/harness.py')
        extension = {'policy': 'dqm-v1', 'driver_ref': 'driver/synthetic.c',
                     'engineering_ref': eng_ref, 'engineering_sha256': digest(raw),
                     'dynamic_record_id': record['id'],
                     'observations': observations,
                     'scope': {'role': role, 'refs': ['scope/version.txt']}}
        record.setdefault('extensions', {})['driver_quality_v1'] = extension
        return record

    def dynamic(self):
        obs = record_observation('COMPLETED', 1, 'COMPLETED', True, True)
        return self.dynamic_record(obs, version='v1')

    def test_qualified_quality_preserves_confirmation_and_summary(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        reply = self.evidence(record)
        self.assertTrue(reply['success'])
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['verdict'], 'CONFIRMED')
        stored = self.read_json(self.run_dir / 'findings/FIND-001/verdict.json')
        self.assertEqual(stored['extensions']['quality']['eligibility'], 'ELIGIBLE')
        self.assertEqual(stored['extensions']['quality']['profile'], 'QUALIFIED')
        self.assertTrue(self.call('validate')['data']['valid'])
        self.call('report')
        report = self.read_json(self.run_dir / 'reports/summary.json')
        self.assertEqual(report['rows'][0]['quality']['policy'], 'dqm-v1')
        md = (self.run_dir / 'reports/summary.md').read_text()
        self.assertIn('Driver profile', md)

    def test_missing_package_requires_review_not_legacy_fallback(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        self.evidence(self.dynamic())
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('QUALITY_EVIDENCE_MISSING', verdict['data']['review_reasons'])
        self.assertIn('QUALITY_EVIDENCE_MISSING', verdict['data']['missing_info'])
        self.assertFalse((self.run_dir / 'findings/FIND-001/verdict.json').exists())

    def test_unknown_engineering_item_requires_review(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), status='UNKNOWN')
        self.assertTrue(self.evidence(record)['success'])
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('QUALITY_REVIEW_REQUIRED', verdict['data']['review_reasons'])
        self.assertIn('QUALITY_Q01_UNKNOWN', verdict['data']['missing_info'])
        self.assertIn('QUALITY_Q06_UNKNOWN', verdict['data']['missing_info'])

    def test_review_cannot_upgrade_unknown_quality_to_confirmed(self):
        self.init_trial()
        self.write_input('review/notes.txt', 'synthetic review note\n')
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), status='UNKNOWN')
        self.assertTrue(self.evidence(record)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'REVIEW_REQUIRED')
        review = self.review_record(version='v1')
        review['refs'] = ['review/notes.txt']
        self.assertTrue(self.evidence(review)['success'])
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(verdict['data']['basis'], 'NONE')
        self.assertIn('QUALITY_Q01_UNKNOWN', verdict['data']['missing_info'])

    def test_hard_failure_excludes_dynamic_without_erasing_static(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), status='FAIL')
        self.assertTrue(self.evidence(record)['success'])
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['verdict'], 'INCONCLUSIVE')
        stored = self.read_json(self.run_dir / 'findings/FIND-001/verdict.json')
        self.assertEqual(stored['extensions']['quality']['eligibility'], 'EXCLUDED')
        self.assertEqual(stored['extensions']['quality']['profile'], 'UNQUALIFIED')
        self.assertIsNone(stored['dynamic_verdict'])
        self.assertEqual(stored['static_verdict'], 'CONFIRMED')
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_fixed_scope_requires_review(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), role='FIXED')
        self.assertTrue(self.evidence(record)['success'])
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['status'], 'REVIEW_REQUIRED')

    def test_tampered_driver_is_rejected_by_archive_validation(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        self.assertTrue(self.evidence(record)['success'])
        archive = self.run_dir / 'evidence/DYNAMIC-001'
        manifest = self.read_json(archive / 'manifest.json')
        driver = next(entry for entry in manifest['refs']
                      if entry['ref'] == 'driver/synthetic.c')
        blob = archive / 'blobs' / driver['sha256']
        self.assertTrue(blob.is_file())
        blob.write_bytes(b'/* modified driver fixture */\n')
        validation = self.call('validate', code=3)
        self.assertFalse(validation['data']['valid'])

    def test_bad_engineering_digest_is_input_error_and_no_archive(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        record['extensions']['driver_quality_v1']['engineering_sha256'] = '0' * 64
        reply = self.evidence(record, code=2)
        self.assertFalse(reply['success'])
        self.assertFalse((self.run_dir / 'evidence/DYNAMIC-001').exists())

    def test_legacy_policy_unchanged_and_unknown_policy_rejected(self):
        self.init_trial(policy=False)
        self.assertEqual(self.call('status')['data']['versions'].get(
            'quality_policy'), None)
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        self.evidence(self.dynamic())
        verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['verdict'], 'CONFIRMED')
        self.assertIsNone(self.read_json(
            self.run_dir / 'findings/FIND-001/verdict.json')['extensions'].get('quality'))
        self.call('init', '--quality-policy', 'future-v9', code=2)

    def test_legacy_policy_rejects_quality_extension_archive(self):
        self.init_trial(policy=False)
        record = self.add_quality(self.dynamic())
        self.evidence(record, code=2)
        self.assertFalse((self.run_dir / 'evidence/DYNAMIC-001').exists())

    def test_driver_bundle_binds_all_archived_files(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), bundle=True)
        self.assertTrue(self.evidence(record)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'CONFIRMED')
        manifest = self.read_json(
            self.run_dir / 'evidence/DYNAMIC-001/manifest.json')
        helper = next(entry for entry in manifest['refs']
                      if entry['ref'] == 'driver/harness.py')
        self.assertEqual(helper['sha256'], digest(b'# synthetic harness\n'))
        blob = self.run_dir / 'evidence/DYNAMIC-001/blobs' / helper['sha256']
        blob.write_bytes(b'# modified harness\n')
        self.assertFalse(self.call('validate', code=3)['data']['valid'])

    def test_driver_bundle_rejects_bad_helper_digest(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), bundle=True)
        raw = (self.inputs / 'quality/engineering.json').read_bytes()
        opinion = json.loads(raw)
        opinion['driver_files'][0]['sha256'] = '0' * 64
        new_raw = json.dumps(opinion).encode('utf-8')
        self.write_input('quality/engineering.json', new_raw)
        extension = record['extensions']['driver_quality_v1']
        extension['engineering_sha256'] = digest(new_raw)
        self.evidence(record, code=2)
        self.assertFalse((self.run_dir / 'evidence/DYNAMIC-001').exists())

    def test_zero_byte_log_is_declared_not_archived_as_evidence_blob(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), zero_note=True)
        self.assertTrue(self.evidence(record)['success'])
        manifest = self.read_json(
            self.run_dir / 'evidence/DYNAMIC-001/manifest.json')
        self.assertNotIn('logs/empty-build.log',
                         [entry['ref'] for entry in manifest['refs']])
        self.assertNotIn('logs/empty-build.log', record['refs'])

    def test_zero_byte_declaration_rejects_traversal(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), zero_note=True)
        raw = (self.inputs / 'quality/engineering.json').read_bytes()
        opinion = json.loads(raw)
        opinion['items'][0]['zero_byte_refs'] = ['../escape.log']
        new_raw = json.dumps(opinion).encode('utf-8')
        self.write_input('quality/engineering.json', new_raw)
        record['extensions']['driver_quality_v1']['engineering_sha256'] = digest(
            new_raw)
        self.evidence(record, code=2)

    def test_invalid_policy_metadata_does_not_silently_fallback(self):
        self.init_trial()
        meta_path = self.run_dir / 'metadata.json'
        meta = self.read_json(meta_path)
        meta['versions']['quality_policy'] = 'future-v9'
        meta_path.write_text(json.dumps(meta), encoding='utf-8')
        self.call('status', code=3)

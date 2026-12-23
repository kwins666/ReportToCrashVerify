"""Regression coverage for independent review of the DQM v1 policy gate."""

import hashlib
import json

from intake import validate_document
from test_cli_review import ReviewCliTestCase
import test_quality_integration as quality_base


def digest(data):
    return hashlib.sha256(data).hexdigest()


class QualityReviewRegressionTests(ReviewCliTestCase):
    init_trial = quality_base.QualityGateTests.init_trial
    add_quality = quality_base.QualityGateTests.add_quality
    dynamic = quality_base.QualityGateTests.dynamic

    def test_excluded_quality_keeps_existing_conflict_review_gate(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='LIKELY_FALSE', version='v1'))
        record = self.add_quality(
            self.dynamic(), observation_overrides={'Q12': 'FAIL'})
        self.assertTrue(self.evidence(record)['success'])
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('EVIDENCE_CONFLICT', reply['data']['review_reasons'])
        self.assertFalse((self.run_dir / 'findings/FIND-001/verdict.json').exists())

    def test_excluded_quality_keeps_explicit_review_reason(self):
        self.init_trial()
        static = self.static_record(
            verdict='CONFIRMED', version='v1',
            extensions={'review_reasons': ['MISSING_COUNTER_EVIDENCE_REVIEW']})
        self.evidence(static)
        record = self.add_quality(self.dynamic(), status='FAIL')
        self.assertTrue(self.evidence(record)['success'])
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('MISSING_COUNTER_EVIDENCE_REVIEW',
                      reply['data']['review_reasons'])
        self.assertFalse((self.run_dir / 'findings/FIND-001/verdict.json').exists())

    def test_replaced_dynamic_evidence_requires_fresh_review(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        first = self.add_quality(
            self.dynamic(), observation_overrides={'Q12': 'UNKNOWN'})
        self.assertTrue(self.evidence(first)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'REVIEW_REQUIRED')
        self.write_input('review/notes.txt', 'synthetic independent review note\n')
        review = self.review_record(record_id='REVIEW-001', version='v1')
        self.assertTrue(self.evidence(review)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'INCONCLUSIVE')
        second = self.add_quality(self.dynamic(), status='UNKNOWN')
        second['id'] = 'DYNAMIC-002'
        second['extensions']['driver_quality_v1']['dynamic_record_id'] = 'DYNAMIC-002'
        replaced = self.evidence(second)
        self.assertTrue(replaced['success'])
        self.assertEqual(replaced['data']['review_count'], 0)
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['status'], 'REVIEW_REQUIRED')
        self.assertEqual(reply['data']['reviews'], 0)
        fresh = self.review_record(record_id='REVIEW-002', version='v1')
        self.assertTrue(self.evidence(fresh)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'INCONCLUSIVE')

    def test_quality_item_order_is_not_part_of_the_contract(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        engineering = (self.inputs / 'quality/engineering.json').read_bytes()
        opinion = json.loads(engineering)
        opinion['items'].reverse()
        new_engineering = json.dumps(opinion).encode('utf-8')
        self.write_input('quality/engineering.json', new_engineering)
        extension = record['extensions']['driver_quality_v1']
        extension['engineering_sha256'] = digest(new_engineering)
        extension['observations'].reverse()
        self.assertTrue(self.evidence(record)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'CONFIRMED')

    def test_pending_and_excluded_quality_are_not_masked(self):
        self.init_trial()
        dynamic = self.add_quality(self.dynamic(), status='UNKNOWN')
        self.assertTrue(self.evidence(dynamic)['success'])
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['status'], 'PENDING')
        self.assertIn('QUALITY_Q01_UNKNOWN', reply['data']['missing_info'])
        self.assertIn('QUALITY_Q06_UNKNOWN', reply['data']['missing_info'])
        excluded = self.add_quality(self.dynamic(), status='FAIL')
        excluded['id'] = 'DYNAMIC-002'
        excluded['extensions']['driver_quality_v1']['dynamic_record_id'] = 'DYNAMIC-002'
        self.assertTrue(self.evidence(excluded)['success'])
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['status'], 'PENDING')
        self.assertEqual(reply['data']['dynamic_status'], 'BLOCKED')
        self.assertIsNone(reply['data']['dynamic_verdict'])

    def test_pinned_limitation_reports_unavailable_quality(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        self.evidence(self.limitation_record(
            branch='dynamic', status='SKIPPED', version='v1'))
        reply = self.call('verdict', 'FIND-001')
        self.assertEqual(reply['data']['verdict'], 'INCONCLUSIVE')
        stored = self.read_json(self.run_dir / 'findings/FIND-001/verdict.json')
        self.assertEqual(stored['extensions']['quality']['eligibility'],
                         'UNAVAILABLE')
        self.assertEqual(stored['extensions']['quality']['policy'], 'dqm-v1')
        self.assertIsNone(stored['extensions']['quality']['profile'])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_reserved_quality_key_is_rejected_outside_top_level(self):
        self.init_trial()
        record = self.add_quality(self.dynamic())
        record['provenance']['driver_quality_v1'] = {'policy': 'dqm-v1'}
        self.evidence(record, code=2)
        self.assertFalse((self.run_dir / 'evidence/DYNAMIC-001').exists())

    def test_quality_summary_in_html_and_chinese_reasons(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic(), status='UNKNOWN')
        self.assertTrue(self.evidence(record)['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'REVIEW_REQUIRED')
        self.write_input('review/notes.txt', 'synthetic independent review note\n')
        self.assertTrue(self.evidence(
            self.review_record(version='v1'))['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'INCONCLUSIVE')
        self.call('report')
        self.call('report', '--locale', 'zh-CN')
        html = (self.run_dir / 'reports/summary.html').read_text('utf-8')
        zh = (self.run_dir / 'reports/summary.zh-CN.html').read_text('utf-8')
        md = (self.run_dir / 'reports/summary.md').read_text('utf-8')
        finding_zh = (self.run_dir / 'reports/findings/FIND-001.html').read_text(
            'utf-8')
        stored = self.read_json(self.run_dir / 'findings/FIND-001/verdict.json')
        binding = stored['extensions']['quality']['binding_sha256']
        self.assertIn('Quality evidence', html)
        self.assertIn('质量原因码', zh)
        self.assertIn('Q01_UNKNOWN', zh)
        self.assertIn('Binding SHA-256', md)
        for content in (md, html, zh, finding_zh):
            self.assertIn(binding, content)
        self.assertIn('质量证据', finding_zh)

    def test_quality_binding_changes_with_cited_artifact_bytes(self):
        self.init_trial()
        record = self.add_quality(self.dynamic())
        from driver_quality import validate_extension
        artifacts = {ref: (self.inputs / ref).read_bytes()
                     for ref in record['refs']}
        first = validate_extension(record, artifacts)['binding_sha256']
        changed = dict(artifacts)
        changed['logs/run.txt'] = b'different log bytes\n'
        second = validate_extension(record, changed)['binding_sha256']
        self.assertNotEqual(first, second)

    def test_quality_binding_includes_nested_only_archived_artifacts(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        record['dynamic']['log_refs'] = ['logs/nested-only.log']
        self.write_input('logs/nested-only.log', 'nested log A\n')
        self.assertTrue(self.evidence(record)['success'])
        manifest = self.read_json(
            self.run_dir / 'evidence/DYNAMIC-001/manifest.json')
        self.assertIn('logs/nested-only.log',
                      [entry['ref'] for entry in manifest['refs']])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'CONFIRMED')
        binding = self.read_json(
            self.run_dir / 'findings/FIND-001/verdict.json')[
                'extensions']['quality']['binding_sha256']
        from driver_quality import validate_extension
        artifacts = {entry['ref']: (self.run_dir / 'evidence/DYNAMIC-001/blobs'
                                   / entry['sha256']).read_bytes()
                     for entry in manifest['refs']}
        changed = dict(artifacts)
        changed['logs/nested-only.log'] = b'nested log B\n'
        self.assertNotEqual(
            binding, validate_extension(record, changed)['binding_sha256'])

    def test_zero_byte_declaration_cannot_alias_nested_archived_ref(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        record = self.add_quality(self.dynamic())
        record['dynamic']['log_refs'] = ['logs/nested-only.log']
        self.write_input('logs/nested-only.log', 'real nonempty log\n')
        raw = (self.inputs / 'quality/engineering.json').read_bytes()
        opinion = json.loads(raw)
        opinion['items'][0]['zero_byte_refs'] = ['logs/nested-only.log']
        new_raw = json.dumps(opinion).encode('utf-8')
        self.write_input('quality/engineering.json', new_raw)
        record['extensions']['driver_quality_v1']['engineering_sha256'] = digest(
            new_raw)
        self.evidence(record, code=2)
        self.assertFalse((self.run_dir / 'evidence/DYNAMIC-001').exists())

    def test_removing_metadata_pin_cannot_downgrade_run(self):
        self.init_trial()
        self.evidence(self.static_record(verdict='CONFIRMED', version='v1'))
        self.assertTrue(self.evidence(
            self.add_quality(self.dynamic()))['success'])
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['verdict'],
                         'CONFIRMED')
        stored_before = (self.run_dir / 'findings/FIND-001/verdict.json').read_bytes()
        for name in ('metadata.json', 'manifest.json'):
            path = self.run_dir / name
            data = self.read_json(path)
            data['versions'].pop('quality_policy')
            path.write_text(json.dumps(data), encoding='utf-8')
        reply = self.call('verdict', 'FIND-001', code=3)
        self.assertFalse(reply['success'])
        self.assertEqual(
            (self.run_dir / 'findings/FIND-001/verdict.json').read_bytes(),
            stored_before)
        validation = self.call('validate', code=3)
        self.assertFalse(validation['success'])

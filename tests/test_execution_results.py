"""Task 7 evidence-bound diagnostics/coverage tests (offline only)."""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_results as er
import observations
from tools.controller import collect
from tools.controller.collect import CollectError


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, name, data):
        path = self.root / name
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data)
        return path

    def test_collects_only_allowlisted_nonempty_regular_artifacts(self):
        self.write('run.log', 'synthetic PASS\n')
        self.write('unrelated-secret.txt', 'must not be read')
        got = collect.collect_artifacts(str(self.root), names=('run.log',))
        self.assertEqual(set(got['artifacts']), {'run.log'})
        self.assertEqual(got['sha256']['run.log'], __import__('hashlib').sha256(b'synthetic PASS\n').hexdigest())

    def test_empty_missing_wrong_type_and_symlink_fail(self):
        self.write('run.log', b'')
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log',))
        (self.root / 'run.log').unlink()
        (self.root / 'real').write_text('x')
        os.symlink(self.root / 'real', self.root / 'run.log')
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log',))
        (self.root / 'run.log').unlink()
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log', 'sanitizer.log'))
        self.write('run.log', b'x' * 20)
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log',), max_file_bytes=10)
        self.write('sanitizer.log', b'x' * 20)
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log', 'sanitizer.log'), max_file_bytes=20, max_total_bytes=25)

    def test_rejects_unknown_allowlist_and_total_size(self):
        self.write('run.log', 'ok')
        with self.assertRaises(CollectError):
            collect.collect_artifacts(str(self.root), names=('run.log', '../secret'))

    def test_sanitizer_availability_full_incomplete_unavailable(self):
        full = collect.parse_sanitizer_log('AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n')
        self.assertEqual(full['detectors']['asan']['availability'], 'FULL')
        self.assertEqual(full['detectors']['ubsan']['availability'], 'UNAVAILABLE')
        clean = collect.parse_sanitizer_log('RTC-SANITIZER-ENABLED: asan\nno errors reported\n')
        self.assertEqual(clean['detectors']['asan']['availability'], 'CLEAN')
        self.assertEqual(clean['detectors']['ubsan']['availability'], 'UNAVAILABLE')
        partial = collect.parse_sanitizer_log('ERROR: AddressSanitizer detected\n')
        self.assertEqual(partial['detectors']['asan']['availability'], 'INCOMPLETE')
        self.assertTrue(all(v['availability'] == 'UNAVAILABLE' for v in collect.parse_sanitizer_log('all tests passed\n')['detectors'].values()))

    def test_coverage_derived_level_and_unrelated_rejected(self):
        raw = json.dumps({'schema_version': 1, 'finding_id': 'FIND-001', 'test_id': 't', 'targets': ['a', 'b'], 'covered': ['a'], 'complete': True})
        c = collect.parse_coverage_document(raw, finding_id='FIND-001', test_ids=['t'])
        self.assertEqual(c['level'], 'partial')
        for finding, tests in (('FIND-002', ['t']), ('FIND-001', ['other'])):
            with self.assertRaises(CollectError):
                collect.parse_coverage_document(raw, finding_id=finding, test_ids=tests)
        raw = json.dumps({'schema_version': 1, 'finding_id': 'FIND-001', 'test_id': 't', 'targets': ['a'], 'covered': ['a'], 'complete': True})
        self.assertEqual(collect.parse_coverage_document(raw, finding_id='FIND-001', test_ids=['t'])['level'], 'full')
        raw = json.dumps({'schema_version': 1, 'finding_id': 'FIND-001', 'test_id': 't', 'targets': ['a'], 'covered': [], 'complete': True})
        self.assertEqual(collect.parse_coverage_document(raw, finding_id='FIND-001', test_ids=['t'])['level'], 'uncovered')


class ResultBindingTests(unittest.TestCase):
    def test_binding_digest_detects_tampering_fields(self):
        d = {'schema_version': 1, 'run_id': 'r', 'plan_id': 'a' * 64}
        b = er.build_binding.__globals__['canonical_bytes']
        self.assertTrue(er.binding_digest(d))
        # Validate tampering via record-local validator, using a minimal shape.
        binding = {**d, 'finding_id': 'FIND-001', 'version': 'v1', 'source_sha256': 'sha256:' + '1' * 64,
                   'image_digest': 'sha256:' + '2' * 64, 'test_ids': ['t'], 'artifact_sha256': {'run.log': '3' * 64},
                   'coverage_level': None}
        import hashlib
        binding['observation_sha256'] = hashlib.sha256(er.canonical_bytes({k: None for k in (
            'collection_status', 'process_exit_code', 'target_status', 'covered',
            'related', 'dynamic_verdict', 'evidence_conflict')})).hexdigest()
        binding['binding_sha256'] = er.binding_digest(binding)
        record = {'kind': 'dynamic', 'finding_id': 'FIND-001', 'version': 'v1', 'extensions': {'rtc_execution': binding}}
        er.validate_record_binding(record, 'FIND-001', 'v1')
        changed = copy.deepcopy(record); changed['extensions']['rtc_execution']['version'] = 'v2'
        with self.assertRaises(er.ResultEvidenceError):
            er.validate_record_binding(changed, 'FIND-001', 'v2')
        with self.assertRaises(er.ResultEvidenceError):
            er.validate_record_binding(record, 'FIND-002', 'v1')


if __name__ == '__main__':
    unittest.main()

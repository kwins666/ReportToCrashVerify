"""Task 7 integration: controller job provenance reaches archived evidence.

Offline only: fake job snapshot and synthetic test logs. Never invokes Docker
or CMake. The archive write itself goes through real rtc CLI subprocesses.
"""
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

import cli_review
import cli_support
import execution_plan as ep
import execution_results as er


class ArchiveProvenanceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / 'project'
        self.project.mkdir()
        self.home = self.root / 'home'
        self.home.mkdir()
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        init = cli_support.call(self.project, 'init', env=self.env)
        self.run = Path(init['data']['run_dir'])
        self.run_id = init['run_id']
        mapping = {'pointer': '/issues/0/description', 'path': 'src/example.cpp',
                   'version': 'synthetic-1', 'title': 'Synthetic job finding',
                   'type': 'CWE-787'}
        (self.project / 'report.json').write_text(json.dumps({'issues': [{'description': 'Synthetic claim'}]}))
        cli_support.call(self.project, 'import', '--format', 'json', '--file', 'report.json',
                         '--mapping', json.dumps([mapping]), env=self.env)
        meta = json.loads((self.run / 'metadata.json').read_text())
        project_id = meta['project']['id']
        self.job_id = 'job-' + 'b' * 32
        self.plan = {
            'schema_version': 1, 'project_id': project_id, 'run_id': self.run_id,
            'source_sha256': 'sha256:' + '1' * 64, 'image_digest': 'sha256:' + '2' * 64,
            'platform': {'os': 'linux', 'architecture': 'amd64'},
            'recipe_id': 'ctest-approved-v1', 'test_ids': ['synthetic_example_test'],
            'profiles': ['standard'],
            'limits': {'cpu_count': 4, 'memory_bytes': 8 * 1024 ** 3,
                       'max_duration_seconds': 3600, 'build_retries': 2, 'test_retries': 2},
            'policy_version': ep.POLICY_VERSION,
        }
        self.plan_id = ep.plan_id(self.plan)
        (self.run / 'execution/plans').mkdir(parents=True)
        (self.run / 'execution/jobs').mkdir(parents=True)
        (self.run / 'execution/plans' / (self.plan_id + '.json')).write_text(json.dumps(self.plan, sort_keys=True))
        self.artifacts = self.root / 'artifacts'
        self.artifacts.mkdir()
        (self.artifacts / 'run.log').write_text('synthetic acceptance PASS\n')
        (self.artifacts / 'sanitizer.log').write_text('RTC-SANITIZER-ENABLED: asan,ubsan\nno sanitizer findings\n')
        (self.artifacts / 'coverage.json').write_text(json.dumps({
            'schema_version': 1, 'finding_id': 'FIND-001', 'test_id': 'synthetic_example_test',
            'targets': ['src/example.cpp:10'], 'covered': ['src/example.cpp:10'], 'complete': True}))

    def job(self, *, real=True, status='COMPLETED'):
        return {'schema_version': 1, 'controller': 'rtc-recipe-jobs-library', 'job_id': self.job_id,
                'run_id': self.run_id, 'project_id': self.plan['project_id'], 'plan_id': self.plan_id,
                'recipe_id': self.plan['recipe_id'], 'recipe_version': 1,
                'recipe_commands_digest': 'd' * 64, 'build_key': 'sha256:' + '4' * 64,
                'test_key': 'sha256:' + '5' * 64, 'status': status, 'code': None,
                'ok': real and status == 'COMPLETED', 'executed_real': bool(real),
                'simulated': not real, 'synthetic': False, 'backend': 'docker',
                'build': {'status': 'COMPLETED', 'exit_code': 0, 'cleanup': 'CLEAN'},
                'test': {'status': 'COMPLETED', 'exit_code': 0, 'cleanup': 'CLEAN'},
                'attempts': {'total': 2, 'build': 1, 'test': 1}, 'budget': {}, 'lease_id': 'L1',
                'finding_ids': ['FIND-001'], 'associations': [], 'gaps': [],
                'workspace_cleanup': 'CLEAN'}

    def finding(self):
        return {'id': 'FIND-001', 'version': 'synthetic-1',
                'locations': [{'path': 'src/example.cpp', 'start_line': 10}]}

    def persist_job(self, job):
        payload = {'schema_version': 1, 'kind': 'rtc-project-job-state', 'terminal': True,
                   'job': job, 'finding_ids': ['FIND-001'], 'recipe_version': 1,
                   'recipe_commands_digest': 'd' * 64, 'workspace_cleanup': 'CLEAN'}
        (self.run / 'execution/jobs' / (self.job_id + '.json')).write_text(json.dumps(payload))

    def test_real_job_proposes_dynamic_record_and_archives_with_rtc(self):
        job = self.job()
        self.persist_job(job)
        record, directory = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                                 record_id='DYNAMIC-JOB-1', related=False)
        self.assertEqual(record['kind'], 'dynamic')
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'NOT_REPRODUCED')
        self.assertEqual(record['dynamic']['coverage']['level'], 'full')
        self.assertIn('rtc_execution', record['extensions'])
        self.assertEqual(set(record['refs']), {'run.log', 'coverage.json', 'sanitizer.log'})
        record_path = self.root / 'record.json'
        record_path.write_text(json.dumps(record))
        out = cli_support.call(self.project, 'evidence', 'FIND-001', '--file', str(record_path),
                               '--base-dir', directory, '--run', self.run_id, env=self.env)
        self.assertTrue(out['success'])

    def test_simulated_job_cannot_become_dynamic_evidence(self):
        record, _ = er.proposed_evidence(self.run, self.job(real=False), self.finding(), artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-2', related=False)
        self.assertEqual(record['kind'], 'limitation')
        self.assertEqual(record['limitation']['branch'], 'dynamic')

    def test_missing_log_yields_limitation_not_negative_result(self):
        (self.artifacts / 'run.log').unlink()
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(), artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-3', related=False)
        self.assertEqual(record['kind'], 'limitation')

    def test_coverage_unrelated_stays_no_dynamic_claim(self):
        (self.artifacts / 'coverage.json').write_text(json.dumps({
            'schema_version': 1, 'finding_id': 'FIND-002', 'test_id': 'synthetic_example_test',
            'targets': ['a'], 'covered': ['a'], 'complete': True}))
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(), artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-4', related=False)
        self.assertEqual(record['kind'], 'dynamic')
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'INCONCLUSIVE')
        self.assertIsNone(record['dynamic'].get('coverage'))

    def test_persisted_job_must_still_be_real_when_validating_archive(self):
        job = self.job()
        self.persist_job(job)
        record, directory = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                                 record_id='DYNAMIC-JOB-5', related=False)
        record_path = self.root / 'record-5.json'
        record_path.write_text(json.dumps(record))
        cli_support.call(self.project, 'evidence', 'FIND-001', '--file', str(record_path),
                         '--base-dir', directory, '--run', self.run_id, env=self.env)
        self.assertTrue(cli_support.call(self.project, 'validate', '--run', self.run_id, env=self.env)['data']['valid'])
        forged = self.job(real=False)
        self.persist_job(forged)
        out = cli_support.call(self.project, 'validate', '--run', self.run_id, env=self.env, code=3)
        self.assertFalse(out['data']['valid'])

    def test_record_binding_digest_is_checked_before_archive(self):
        job = self.job()
        self.persist_job(job)
        record, directory = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                                 record_id='DYNAMIC-JOB-6', related=False)
        record['extensions']['rtc_execution']['source_sha256'] = 'sha256:' + '9' * 64
        record_path = self.root / 'record-6.json'
        record_path.write_text(json.dumps(record))
        out = cli_support.call(self.project, 'evidence', 'FIND-001', '--file', str(record_path),
                               '--base-dir', directory, '--run', self.run_id, code=2, env=self.env)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_missing_sanitizer_evidence_cannot_support_negative_verdict(self):
        (self.artifacts / 'sanitizer.log').unlink()
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(),
                                         artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-7', related=False)
        self.assertNotEqual(record['dynamic']['dynamic_verdict'], 'NOT_REPRODUCED')
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'INCONCLUSIVE')
        (self.artifacts / 'sanitizer.log').write_text('RTC-SANITIZER-ENABLED: asan\nRTC-SANITIZER-ENABLED: ubsan\n')
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(),
                                         artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-8', related=False)
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'NOT_REPRODUCED')

    def test_tampered_verdict_field_fails_binding(self):
        job = self.job()
        self.persist_job(job)
        record, directory = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                                 record_id='DYNAMIC-JOB-9', related=False)
        record['dynamic']['dynamic_verdict'] = 'REPRODUCED'
        record['dynamic']['related'] = True
        record['dynamic']['evidence_conflict'] = False
        with self.assertRaises(er.ResultEvidenceError):
            er.validate_record_binding(record, 'FIND-001', 'synthetic-1')

    def test_partial_coverage_never_allows_not_reproduced(self):
        (self.artifacts / 'coverage.json').write_text(json.dumps({
            'schema_version': 1, 'finding_id': 'FIND-001', 'test_id': 'synthetic_example_test',
            'targets': ['src/example.cpp:10', 'src/example.cpp:11'],
            'covered': ['src/example.cpp:10'], 'complete': True}))
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(),
                                         artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-10', related=False)
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'COVERAGE_UNKNOWN')

    def test_full_sanitizer_report_cannot_be_labelled_unrelated(self):
        (self.artifacts / 'sanitizer.log').write_text(
            'RTC-SANITIZER-ENABLED: asan\nAddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n')
        record, _ = er.proposed_evidence(self.run, self.job(), self.finding(),
                                         artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-11', related=False)
        self.assertNotEqual(record['dynamic']['dynamic_verdict'], 'NOT_REPRODUCED')

    def test_real_failed_test_is_dynamic_failure_not_skipped_limitation(self):
        job = self.job()
        job['status'] = 'EXECUTION_FAILED'; job['ok'] = False; job['test']['status'] = 'EXECUTION_FAILED'; job['test']['exit_code'] = 2
        self.persist_job(job)
        record, _ = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                         record_id='DYNAMIC-JOB-12', related=None)
        self.assertEqual(record['kind'], 'dynamic')
        self.assertEqual(record['dynamic']['dynamic_verdict'], 'EXECUTION_FAILED')
        self.assertEqual(record['dynamic']['process_exit_code'], 2)

    def test_simulated_limitation_proposal_can_be_archived(self):
        job = self.job(real=False)
        self.persist_job(job)
        record, directory = er.proposed_evidence(self.run, job, self.finding(), artifacts_dir=self.artifacts,
                                                 record_id='LIMIT-JOB-13', related=False)
        self.assertEqual(record['kind'], 'limitation')
        record_path = self.root / 'record-13.json'
        record_path.write_text(json.dumps(record))
        out = cli_support.call(self.project, 'evidence', 'FIND-001', '--file', str(record_path),
                               '--base-dir', directory, '--run', self.run_id, env=self.env)
        self.assertTrue(out['success'])
        self.assertEqual(out['data']['id'], 'LIMIT-JOB-13')


if __name__ == '__main__':
    unittest.main()

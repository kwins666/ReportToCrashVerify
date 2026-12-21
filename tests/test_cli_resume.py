"""Process-level tests for Task 5: resume, validate and offline report export."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from cli_support import SCRIPTS, call, call_script, invoke, reply_from
import cli_support
import cli_fingerprints
import cli_intake
import cli_reports
import cli_review
import execution_journal
import run_store
import state
from observations import record_observation


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


STATIC_ONLY_OBSERVATION = record_observation(
    'COMPLETED', 0, 'COMPLETED', True, False)
REPRODUCED_OBSERVATION = record_observation(
    'COMPLETED', 1, 'COMPLETED', True, True)


class ResumeCliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.inputs = self.project / 'evidence-inputs'
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.maxDiff = None
        self.workspace = self.project / '.report-to-crash-verify'
        self.run_dir = None

    # -- process and filesystem helpers ----------------------------------
    def call(self, *args, code=0, stdin=None):
        return call(self.project, *args, code=code, stdin=stdin, env=self.env)

    def call_script(self, script, *args, code=0):
        return call_script(self.project, script, *args, code=code,
                           env=self.env)

    def write_text(self, relative, text):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def write_input(self, relative, data):
        path = self.inputs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding='utf-8')
        else:
            path.write_bytes(data)
        return path

    def write_record(self, record, name=None):
        name = name or f"record-{record['id']}.json"
        path = self.inputs / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, ensure_ascii=False, indent=1),
                        encoding='utf-8')
        return path

    def evidence(self, record, *, code=0, finding_id='FIND-001', extra=()):
        path = self.write_record(record)
        try:
            argument = path.relative_to(self.project).as_posix()
        except ValueError:
            argument = str(path)
        return self.call('evidence', finding_id, '--file', argument, *extra,
                         code=code)

    def read_json(self, path):
        return json.loads(Path(path).read_text('utf-8'))

    def read_state(self):
        return state.load_state(Path(self.run_dir) / 'state.json')

    @staticmethod
    def tree_hashes(root):
        snapshot = {}
        root = Path(root)
        for path in sorted(root.rglob('*')):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[relative] = ('link', os.readlink(path))
            elif path.is_dir():
                snapshot[relative] = ('dir',)
            elif path.is_file():
                snapshot[relative] = ('file', sha256_hex(path.read_bytes()))
            else:
                snapshot[relative] = ('other',)
        return snapshot

    # -- run + fixture builders -----------------------------------------
    def init_with_findings(self, count=1, *, titles=None, descriptions=None):
        reply = self.call('init')
        self.run_dir = Path(reply['data']['run_dir'])
        issues = []
        mapping = []
        for index in range(count):
            number = index + 1
            description = (descriptions[index] if descriptions
                           else f'Synthetic review claim {number}.')
            title = titles[index] if titles else f'Synthetic finding {number}'
            doc_index = index
            issues.append({'description': 'review input ' + str(doc_index)})
            mapping.append({
                'pointer': f'/issues/{doc_index}/description',
                'path': f'src/example{number}.c',
                'start_line': 12 + index,
                'type': 'CWE-787',
                'cwe': ['CWE-787'],
                'severity': 'HIGH',
                'rule_id': f'R-{number}',
                'version': 'v1',
                'function': 'parse',
                'title': title,
                'description': description,
            })
        self.write_text('report.json', json.dumps({'issues': issues}))
        imported = self.call(
            'import', '--format', 'json', '--file', 'report.json',
            '--mapping', json.dumps(mapping, ensure_ascii=False))
        self.assertEqual(imported['data']['total'], count)
        self.write_input('static/notes.txt', 'synthetic static evidence\n')
        self.write_input('logs/run.txt', 'synthetic dynamic log\n')
        self.write_input('review/notes.txt', 'synthetic review notes\n')
        return self.run_dir

    init_with_finding = init_with_findings

    @staticmethod
    def static_record(*, record_id='STATIC-001', verdict='CONFIRMED',
                      confidence='HIGH', refs=('static/notes.txt',),
                      version='v1', finding_id='FIND-001'):
        refs = list(refs)
        return {
            'kind': 'static',
            'id': record_id,
            'finding_id': finding_id,
            'version': version,
            'provenance': {'kind': 'STATIC_REVIEW',
                           'source': 'synthetic test fixture'},
            'refs': refs,
            'static': {
                'verdict': verdict,
                'confidence': confidence,
                'reason': 'Synthetic static review reason.',
                'supporting': [{
                    'id': 'SE-1', 'kind': 'FACT',
                    'statement': 'Synthetic supporting fact.',
                    'refs': refs, 'limitations': [],
                }],
                'counter': [], 'unknown': [],
            },
        }

    @staticmethod
    def dynamic_record(observation, *, record_id='DYNAMIC-001',
                       refs=('logs/run.txt',), coverage='full',
                       version='v1', finding_id='FIND-001'):
        refs = list(refs)
        dynamic = dict(observation)
        dynamic['coverage'] = {'level': coverage, 'refs': refs}
        dynamic['log_refs'] = refs
        dynamic['duration_ms'] = 25
        dynamic['stop_reason'] = 'completed'
        return {
            'kind': 'dynamic',
            'id': record_id,
            'finding_id': finding_id,
            'version': version,
            'provenance': {'kind': 'DYNAMIC_TEST',
                           'source': 'synthetic test fixture'},
            'refs': refs,
            'dynamic': dynamic,
        }

    @staticmethod
    def review_record(*, record_id='REVIEW-001', gaps=(), version='v1',
                      finding_id='FIND-001', refs=('review/notes.txt',)):
        return {
            'kind': 'independent_review',
            'id': record_id,
            'finding_id': finding_id,
            'version': version,
            'provenance': {'kind': 'OTHER',
                           'source': 'synthetic independent reviewer'},
            'refs': list(refs),
            'independent_review': {
                'role': 'INDEPENDENT_REVIEWER',
                'identity': 'reviewer-synthetic-2',
                'reason': 'Independent review left the conflict unresolved.',
                'gaps': list(gaps),
                'context_isolation': 'HOST_CONFIRMED',
            },
        }

    @staticmethod
    def limitation_record(*, record_id='LIMIT-STATIC-001', branch='static',
                          status='SKIPPED', reason='Synthetic limitation.',
                          gaps=(), version='v1', finding_id='FIND-001',
                          refs=('static/notes.txt',)):
        return {
            'kind': 'limitation',
            'id': record_id,
            'finding_id': finding_id,
            'version': version,
            'provenance': {'kind': 'OTHER',
                           'source': 'synthetic test fixture'},
            'refs': list(refs),
            'limitation': {
                'branch': branch, 'status': status, 'reason': reason,
                'gaps': list(gaps),
            },
        }

    def archive_static(self, finding_id='FIND-001', *, record_id=None,
                       verdict='CONFIRMED', **kwargs):
        number = finding_id.split('-')[-1]
        record = self.static_record(
            record_id=record_id or f'STATIC-{number}',
            finding_id=finding_id, verdict=verdict, **kwargs)
        return self.evidence(record, finding_id=finding_id)

    def archive_dynamic(self, finding_id='FIND-001', *, record_id=None,
                        observation=None, **kwargs):
        number = finding_id.split('-')[-1]
        record = self.dynamic_record(
            observation or REPRODUCED_OBSERVATION,
            record_id=record_id or f'DYNAMIC-{number}',
            finding_id=finding_id, **kwargs)
        return self.evidence(record, finding_id=finding_id)

    def complete_finding(self, finding_id='FIND-001', *,
                         observation=None, static_record=None):
        if static_record is not None:
            self.evidence(static_record, finding_id=finding_id)
        else:
            self.archive_static(finding_id)
        self.archive_dynamic(finding_id, observation=observation)
        return self.call('verdict', finding_id)

    # -- crash scripts ---------------------------------------------------
    def _script(self, name, lines):
        path = self.root / name
        path.write_text('\n'.join([
            'import os',
            'import sys',
            f'sys.path.insert(0, {str(SCRIPTS)!r})',
            'import rtc',
            'import state',
            'import cli_intake',
            'import cli_review',
        ] + lines + ['raise SystemExit(rtc.main(sys.argv[1:]))']) + '\n',
            encoding='utf-8')
        return path

    def die_on_state_save(self, *, after=False, name='die-state.py'):
        lines = [
            '_real_save = state.save',
            'def _dying_save(path, value):',
            "    if str(path).replace('\\\\', '/').endswith('/state.json'):",
        ]
        if after:
            lines += ['        _real_save(path, value)', '        os._exit(9)']
        else:
            lines += ['        os._exit(9)']
        lines += ['    return _real_save(path, value)',
                  'state.save = _dying_save']
        return self._script(name, lines)

    def crash_script(self, name, lines):
        return self._script(name, lines)

    def crash_invoke(self, script, *args):
        process = invoke(self.project, *args, script=script, env=self.env)
        self.assertEqual(process.returncode, 9, (process.stdout, process.stderr))
        return process

    def raise_on_state_save(self, *, name='raise-state.py'):
        """Fail (without killing the process) on every state.json save."""
        lines = [
            '_real_save = state.save',
            'def _dying_save(path, value):',
            "    if str(path).replace('\\\\', '/').endswith('/state.json'):",
            "        raise OSError('injected state save failure')",
            '    return _real_save(path, value)',
            'state.save = _dying_save',
        ]
        return self._script(name, lines)


class ResumeReadinessTests(ResumeCliTestCase):
    def _write_execution_journal(self, run_dir, *, state_name='BUILDING'):
        jobs = Path(run_dir) / 'execution' / 'jobs'
        jobs.mkdir(parents=True, exist_ok=True)
        os.chmod(jobs, 0o700)
        job_id = 'job-' + 'a' * 32
        path = execution_journal.write_journal(
            run_dir, job_id, state=state_name, phase='build')
        return execution_journal.journal_path(run_dir, job_id), path

    def test_resume_exposes_pending_execution_journal_twice_read_only(self):
        run_dir = self.init_with_finding()
        journal_path, _doc = self._write_execution_journal(run_dir)
        before = self.tree_hashes(self.workspace)
        first = self.call('resume')
        second = self.call('resume')
        for reply in (first, second):
            self.assertTrue(reply['success'], reply['errors'])
            data = reply['data']
            self.assertIn('execution_recovery', data)
            self.assertTrue(data['execution_recovery']['pending'])
            self.assertIn('EXECUTION_RECOVERY_REQUIRED',
                          [w.get('code') for w in data['warnings']])
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertTrue(journal_path.is_file())

    def test_resume_reports_malformed_execution_journal_without_mutation(self):
        run_dir = self.init_with_finding()
        journal_path, _doc = self._write_execution_journal(run_dir)
        journal_path.write_text('{broken execution journal', encoding='utf-8')
        before = self.tree_hashes(self.workspace)
        reply = self.call('resume', code=3)
        self.assertFalse(reply['success'])
        data = reply['data']
        self.assertFalse(data['valid'])
        recovery = data['execution_recovery']
        self.assertFalse(recovery['valid'])
        self.assertIn('RECOVERY_JOURNAL_INVALID',
                      [item.get('code') for item in recovery['errors']])
        self.assertIn('RECOVERY_JOURNAL_INVALID',
                      [item.get('code') for item in data['errors']])
        self.assertIn('EXECUTION_RECOVERY_INVALID',
                      [item.get('code') for item in data['warnings']])
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertTrue(journal_path.is_file())

    def test_resume_without_execution_journal_keeps_legacy_shape(self):
        self.init_with_finding()
        reply = self.call('resume')
        self.assertTrue(reply['success'], reply['errors'])
        self.assertNotIn('execution_recovery', reply['data'])
        self.assertNotIn('EXECUTION_RECOVERY_REQUIRED',
                         [item.get('code') for item in reply['data']['warnings']])

    def test_resume_recovers_running_stage_idempotently_and_status_is_read_only(self):
        run_dir = self.init_with_finding()
        state_path = run_dir / 'state.json'
        doc = state.load_state(state_path)
        state.begin_stage(doc, 'FIND-001', 'static', path=state_path)
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['static']['status'], 'RUNNING')
        before = self.tree_hashes(self.workspace)
        self.call('status')
        self.assertEqual(self.tree_hashes(self.workspace), before)

        first = self.call('resume')
        self.assertEqual(first['data']['recovered'], [{
            'finding_id': 'FIND-001', 'stage': 'static',
            'from': 'RUNNING', 'to': 'INTERRUPTED'}])
        self.assertIn({'finding_id': 'FIND-001', 'stage': 'static'},
                      first['data']['pending'])
        self.assertTrue(first['data']['changed'])
        saved = self.read_state()
        self.assertEqual(saved['findings']['FIND-001']['stages']['static']
                         ['status'], 'INTERRUPTED')
        self.assertIsNone(saved['fingerprint'])

        second = self.call('resume')
        third = self.call('resume')
        self.assertEqual(second['data']['pending'], first['data']['pending'])
        self.assertEqual(third['data']['pending'], second['data']['pending'])
        self.assertFalse(second['data']['changed'])
        self.assertFalse(third['data']['changed'])
        self.assertEqual(second['data']['recovered'], [])
        after_second = self.tree_hashes(self.workspace)
        self.call('resume')
        self.assertEqual(self.tree_hashes(self.workspace), after_second)

    def test_unbound_readiness_walks_validated_evidence_to_report_without_lying(self):
        run_dir = self.init_with_finding()
        doc = self.read_state()
        before = cli_reports.cli_readiness(doc, run_dir)
        self.assertEqual(before['fingerprint_mode'], 'unbound')
        self.assertFalse(before['findings']['FIND-001']['static'])
        self.assertEqual(
            {(item['finding_id'], item['stage']) for item in before['ready']},
            {('FIND-001', 'static'), ('FIND-001', 'dynamic')})
        self.assertNotIn(('FIND-001', 'judge'),
                         {(i['finding_id'], i['stage'])
                          for i in before['ready']})

        self.archive_static()
        doc = self.read_state()
        after_static = cli_reports.cli_readiness(doc, run_dir)
        self.assertTrue(after_static['findings']['FIND-001']['static'])
        self.assertFalse(after_static['findings']['FIND-001']['dynamic'])
        # Task 4 deliberately keeps the generic state helpers false unbound.
        self.assertIsNone(doc['fingerprint'])
        self.assertFalse(state.stage_is_current(doc, 'FIND-001', 'static'))
        self.assertFalse(state.branch_resolved(doc, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_reusable(
            doc, run_dir, 'FIND-001', 'static'))

        self.archive_dynamic()
        doc = self.read_state()
        after_pair = cli_reports.cli_readiness(doc, run_dir)
        self.assertFalse(after_pair['findings']['FIND-001']['judge'])
        self.assertIn(('FIND-001', 'judge'),
                      {(i['finding_id'], i['stage'])
                       for i in after_pair['ready']})
        self.assertNotIn(('FIND-001', 'static'),
                         {(i['finding_id'], i['stage'])
                          for i in after_pair['pending']})

        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        doc = self.read_state()
        after_verdict = cli_reports.cli_readiness(doc, run_dir)
        self.assertTrue(after_verdict['findings']['FIND-001']['judge'])
        self.assertEqual(after_verdict['findings']['FIND-001']['report'],
                         False)
        self.assertIn(('FIND-001', 'report'),
                      {(i['finding_id'], i['stage'])
                       for i in after_verdict['ready']})

        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        self.assertEqual(report['data']['verdict_distribution']['CONFIRMED'],
                         1)
        doc = self.read_state()
        after_report = cli_reports.cli_readiness(doc, run_dir)
        self.assertTrue(after_report['findings']['FIND-001']['report'])
        self.assertEqual(after_report['pending'], [])
        self.assertEqual(after_report['ready'], [])
        self.assertTrue(after_report['valid'], after_report['issues'])
        validated = self.call('validate')
        self.assertTrue(validated['data']['valid'], validated['data']['errors'])
        self.assertIsNone(doc['fingerprint'])

    def test_limitation_resolves_branch_for_cli_readiness_and_validates(self):
        run_dir = self.init_with_finding()
        self.archive_dynamic()
        reason = 'Static review was explicitly skipped.'
        out = self.evidence(self.limitation_record(reason=reason))
        self.assertEqual(out['data']['stage_status'], 'SKIPPED')
        doc = self.read_state()
        readiness = cli_reports.cli_readiness(doc, run_dir)
        info = readiness['findings']['FIND-001']
        self.assertTrue(info['static'])
        self.assertTrue(info['dynamic'])
        self.assertFalse(info['judge'])
        # The generic unbound helpers stay conservative.
        self.assertFalse(state.branch_resolved(doc, 'FIND-001', 'static'))
        self.assertIn(('FIND-001', 'judge'),
                      {(i['finding_id'], i['stage'])
                       for i in readiness['ready']})
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['basis'], 'NONE')
        self.assertEqual(final['data']['static_status'], 'SKIPPED')
        valid = self.call('validate')
        self.assertTrue(valid['data']['valid'], valid['data']['errors'])
        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        row = json.loads(
            (run_dir / 'reports/summary.json').read_text('utf-8'))['rows'][0]
        self.assertEqual(row['final_verdict'], 'INCONCLUSIVE')
        self.assertEqual(row['confirmation_type'], 'NONE')
        self.assertEqual(row['static_status'], 'SKIPPED')
        self.assertNotIn('static_limitation', row)


    def test_review_bound_final_verdict_validates_and_missing_review_is_caught(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        conflict = record_observation(
            'COMPLETED', 1, 'COMPLETED', False, True)
        self.archive_dynamic(observation=conflict, coverage='uncovered')
        first = self.call('verdict', 'FIND-001')
        self.assertEqual(first['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('EVIDENCE_CONFLICT', first['data']['review_reasons'])
        review = self.review_record(gaps=['need review'])
        self.assertEqual(self.evidence(review)['data']['review_count'], 1)
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['basis'], 'NONE')
        self.assertEqual(final['data']['reviews'], 1)
        self.assertEqual(final['data']['record_ids']['reviews'],
                         ['REVIEW-001'])
        self.assertIn('need review', final['data']['missing_info'])
        self.assertTrue(self.call('validate')['data']['valid'])
        report = self.call('report')
        self.assertEqual(report['data']['verdict_distribution']['INCONCLUSIVE'],
                         1)
        row = json.loads(
            (run_dir / 'reports/summary.json').read_text('utf-8'))['rows'][0]
        self.assertEqual(row['review_record_ids'], ['REVIEW-001'])
        self.assertIn('evidence/REVIEW-001/record.json',
                      row['evidence_refs'])
        # A missing review archive breaks the verdict binding.
        review_path = run_dir / 'evidence/REVIEW-001/record.json'
        before = review_path.read_bytes()
        review_path.unlink()
        try:
            tampered = self.call('validate', code=3)
            codes = {item['code'] for item in tampered['data']['errors']}
            self.assertIn('EVIDENCE_ARCHIVE_INVALID', codes)
            self.assertIn('VERDICT_BINDING_MISMATCH', codes)
        finally:
            review_path.write_bytes(before)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_fresh_init_only_validate_and_resume_are_valid(self):
        reply = self.call('init')
        self.run_dir = Path(reply['data']['run_dir'])
        validated = self.call('validate')
        self.assertTrue(validated['data']['valid'], validated['data']['errors'])
        self.assertEqual(validated['data']['counts']['findings'], 0)
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertEqual(resumed['data']['pending'], [])
        self.assertEqual(resumed['data']['repairs'], [])
        self.assertFalse(resumed['data']['changed'])


class ValidateTests(ResumeCliTestCase):
    def full_flow(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        self.archive_dynamic()
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        return run_dir

    def test_nonempty_zh_is_fresh(self):
        self.full_flow()
        self.assertTrue(self.call('validate')['data']['valid'])
        self.call('report', '--locale', 'zh-CN')
        self.assertTrue(self.call('validate')['data']['valid'])

    def assert_tamper(self, relative, new_bytes, expected_codes, *,
                      record_id=None, finding_id=None):
        path = Path(self.run_dir) / relative
        before = path.read_bytes() if path.exists() and path.is_file() else None
        if new_bytes is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(new_bytes)
        try:
            tampered = self.tree_hashes(self.workspace)
            reply = self.call('validate', code=3)
            self.assertFalse(reply['success'])
            self.assertFalse(reply['data']['valid'])
            self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
            codes = {item['code'] for item in reply['data']['errors']}
            self.assertTrue(
                codes & set(expected_codes),
                (relative, expected_codes, sorted(codes)))
            if record_id is not None:
                self.assertTrue(
                    any(item.get('record_id') == record_id
                        for item in reply['data']['errors']), reply['data'])
            if finding_id is not None:
                self.assertTrue(
                    any(item.get('finding_id') == finding_id
                        for item in reply['data']['errors']), reply['data'])
            self.assertEqual(self.tree_hashes(self.workspace), tampered)
        finally:
            if before is None:
                if path.exists() or path.is_symlink():
                    path.unlink()
            else:
                path.write_bytes(before)

    def test_validate_is_read_only_and_structurally_complete(self):
        run_dir = self.full_flow()
        before = self.tree_hashes(self.workspace)
        reply = self.call('validate')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertTrue(reply['success'])
        self.assertTrue(reply['data']['valid'])
        self.assertEqual(reply['data']['errors'], [])
        self.assertEqual(reply['data']['run_id'], run_dir.name)
        self.assertGreaterEqual(len(reply['data']['checks']), 20)
        self.assertTrue(all(item['ok'] for item in reply['data']['checks']))
        self.assertEqual(reply['data']['counts']['findings'], 1)
        self.assertEqual(reply['data']['counts']['archives'], 2)
        self.assertEqual(reply['data']['counts']['import'], 'record')
        self.assertEqual(reply['data']['readiness']['pending'], [])
        self.assertTrue(
            reply['data']['readiness']['findings']['FIND-001']['report'])

    def test_validate_detects_state_metadata_and_import_tampering(self):
        run_dir = self.full_flow()
        state_path = run_dir / 'state.json'
        original_state = state_path.read_bytes()

        def state_mutate(func):
            value = json.loads(original_state)
            func(value)
            return json.dumps(value, ensure_ascii=False, indent=2).encode()

        version_99 = state_mutate(lambda v: v.__setitem__('version', 99))
        self.assert_tamper('state.json', version_99,
                           {'STATE_VERSION_UNSUPPORTED'})
        self.assert_tamper('state.json', b'{not json',
                           {'STATE_INVALID'})
        bad_fp = state_mutate(
            lambda v: v['fingerprint'].__setitem__('digest', 'sha256:' + '0' * 64)
            if isinstance(v.get('fingerprint'), dict)
            else None)
        # An unbound run has fingerprint None: make a real but corrupted one.
        fingerprint = state.fingerprint(
            input_report_digest='sha256:' + '1' * 64,
            source_revision='r1', working_tree_digest='sha256:' + '2' * 64,
            build_config_digest='sha256:' + '3' * 64,
            environment_digest='sha256:' + '4' * 64,
            skill_version='v', config_version='v')
        fingerprint['digest'] = 'sha256:' + '0' * 64
        self.assert_tamper(
            'state.json',
            state_mutate(lambda v: v.__setitem__('fingerprint', fingerprint)),
            {'STATE_FINGERPRINT_INVALID'})

        metadata = self.read_json(run_dir / 'metadata.json')
        metadata['version'] = 99
        self.assert_tamper('metadata.json',
                           json.dumps(metadata).encode(),
                           {'METADATA_INVALID'})
        manifest = self.read_json(run_dir / 'manifest.json')
        manifest['created_at'] = '1999-01-01T00:00:00Z'
        self.assert_tamper('manifest.json', json.dumps(manifest).encode(),
                           {'MANIFEST_MISMATCH'})
        config_text = (run_dir / 'config.yaml').read_text('utf-8')
        changed_config = config_text.replace('mode: AUTO',
                                             'mode: INTERACTIVE')
        self.assertNotEqual(changed_config, config_text)
        self.assert_tamper('config.yaml', changed_config.encode(),
                           {'CONFIG_SNAPSHOT_MISMATCH'})
        environment = self.read_json(run_dir / 'environment.json')
        environment['version'] = 99
        self.assert_tamper('environment.json',
                           json.dumps(environment).encode(),
                           {'ENVIRONMENT_INVALID'})

        import_record = self.read_json(run_dir / 'import.json')
        import_record['counts']['findings'] = 99
        self.assert_tamper('import.json', json.dumps(import_record).encode(),
                           {'IMPORT_RECORD_INVALID'})

        input_path = run_dir / import_record['input']['ref']
        self.assert_tamper(import_record['input']['ref'],
                           input_path.read_bytes() + b' ',
                           {'IMPORT_INPUT_MISMATCH'})
        self.assert_tamper('import_result.json',
                           (run_dir / 'import_result.json').read_bytes() + b'\n',
                           {'IMPORT_DIAGNOSTICS_MISMATCH'})
        finding_path = run_dir / 'findings/FIND-001/finding.json'
        finding = json.loads(finding_path.read_bytes())
        finding['title'] = 'Tampered title'
        self.assert_tamper(
            'findings/FIND-001/finding.json',
            json.dumps(finding, ensure_ascii=False, indent=2).encode(),
            {'IMPORT_FINDING_MISMATCH'}, finding_id='FIND-001')
        self.assert_tamper('findings/FIND-001/finding.json', None,
                           {'FINDING_INVALID', 'IMPORT_FINDING_MISMATCH'},
                           finding_id='FIND-001')
        # After every restore the run is valid again.
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_validate_detects_archive_state_pin_and_reference_tampering(self):
        run_dir = self.full_flow()
        record_path = run_dir / 'evidence/STATIC-001/record.json'
        record = self.read_json(record_path)
        record['provenance']['source'] = 'tampered source'
        self.assert_tamper(
            'evidence/STATIC-001/record.json',
            state._serialize(record), {'EVIDENCE_ARCHIVE_INVALID'},
            record_id='STATIC-001', finding_id='FIND-001')

        blobs = sorted((run_dir / 'evidence/STATIC-001/blobs').iterdir())
        blob = blobs[0]
        before = blob.read_bytes()
        self.assert_tamper(blob.relative_to(run_dir).as_posix(),
                           before + b'X', {'EVIDENCE_ARCHIVE_INVALID'},
                           record_id='STATIC-001')
        manifest = self.read_json(
            run_dir / 'evidence/STATIC-001/manifest.json')
        manifest['record_size'] = manifest['record_size'] + 1
        self.assert_tamper(
            'evidence/STATIC-001/manifest.json',
            state._serialize(manifest), {'EVIDENCE_ARCHIVE_INVALID'},
            record_id='STATIC-001')
        self.assert_tamper('evidence/STATIC-001/manifest.json', None,
                           {'EVIDENCE_ARCHIVE_INVALID'},
                           record_id='STATIC-001')

        state_path = run_dir / 'state.json'
        original = state_path.read_bytes()

        def state_mutate(func):
            value = json.loads(original)
            func(value)
            return json.dumps(value, ensure_ascii=False, indent=2).encode()

        def bad_pin(value):
            value['findings']['FIND-001']['stages']['static']['evidence'][
                'record_sha256'] = '0' * 64

        self.assert_tamper('state.json', state_mutate(bad_pin),
                           {'EVIDENCE_PIN_MISMATCH'},
                           record_id='STATIC-001', finding_id='FIND-001')

        def bad_fingerprint(value):
            record = value['findings']['FIND-001']['stages']['static']
            record['fingerprint'] = 'sha256:' + '0' * 64
            record['evidence']['fingerprint'] = 'sha256:' + '0' * 64

        self.assert_tamper('state.json', state_mutate(bad_fingerprint),
                           {'EVIDENCE_FINGERPRINT_MISMATCH'},
                           finding_id='FIND-001')

        def missing_ref(value):
            value['findings']['FIND-001']['stages']['static']['evidence'][
                'refs'].append('evidence/STATIC-001/missing.txt')

        self.assert_tamper('state.json', state_mutate(missing_ref),
                           {'REFERENCE_MISSING'}, finding_id='FIND-001')

        # An escaping symlink added as a reference is rejected as unsafe.
        link = run_dir / 'evidence/STATIC-001/evil.txt'
        outside = self.root / 'outside.txt'
        outside.write_text('outside\n', encoding='utf-8')
        link.symlink_to(outside)
        try:
            self.assert_tamper(
                'state.json',
                state_mutate(lambda v: v['findings']['FIND-001']['stages'][
                    'static']['evidence']['refs'].append(
                        'evidence/STATIC-001/evil.txt')),
                {'REFERENCE_UNSAFE'}, finding_id='FIND-001')
        finally:
            link.unlink()
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_validate_detects_verdict_and_report_tampering(self):
        run_dir = self.full_flow()
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        verdict = self.read_json(verdict_path)
        verdict['confidence'] = 'LOW'
        self.assert_tamper('findings/FIND-001/verdict.json',
                           state._serialize(verdict),
                           {'VERDICT_DIGEST_MISMATCH'},
                           finding_id='FIND-001')
        self.assert_tamper('findings/FIND-001/verdict.json', None,
                           {'VERDICT_MISSING'}, finding_id='FIND-001')

        state_path = run_dir / 'state.json'
        original = state_path.read_bytes()

        def state_mutate(func):
            value = json.loads(original)
            func(value)
            return json.dumps(value, ensure_ascii=False, indent=2).encode()

        def bad_verdict_sha(value):
            value['findings']['FIND-001']['stages']['judge']['evidence'][
                'verdict_sha256'] = '0' * 64

        self.assert_tamper('state.json', state_mutate(bad_verdict_sha),
                           {'VERDICT_DIGEST_MISMATCH'},
                           finding_id='FIND-001')

        def tampered_report_manifest(value):
            value['findings']['FIND-001']['stages']['report']['evidence'][
                'report_manifest_sha256'] = '0' * 64

        self.assert_tamper('state.json', state_mutate(tampered_report_manifest),
                           {'REPORT_PIN_MISMATCH'},
                           finding_id='FIND-001')

        json_path = run_dir / 'reports/summary.json'
        self.assert_tamper('reports/summary.json',
                           json_path.read_bytes() + b' ',
                           {'REPORT_ARTIFACT_MISMATCH', 'REPORT_STALE'})
        self.assert_tamper('reports/summary.md', None,
                           {'REPORT_MISSING'})
        self.assert_tamper('reports/manifest.json', b'{"not": "a manifest"}',
                           {'REPORT_MANIFEST_INVALID'})
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_validate_detects_stale_report_after_new_judgement(self):
        run_dir = self.init_with_findings(2)
        self.complete_finding('FIND-001')
        report = self.call('report')
        self.assertFalse(report['data']['complete'])
        self.assertEqual(report['data']['incomplete'], 1)
        self.assertTrue(self.call('validate')['data']['valid'])

        self.complete_finding('FIND-002', observation=STATIC_ONLY_OBSERVATION)
        stale = self.call('validate', code=3)
        codes = {item['code'] for item in stale['data']['errors']}
        self.assertIn('REPORT_STALE', codes)
        self.assertTrue(all(item['check'].startswith('report.')
                            for item in stale['data']['errors']))
        # report is allowed to repair report-only failures.
        fixed = self.call('report')
        self.assertTrue(fixed['data']['complete'])
        self.assertEqual(fixed['data']['incomplete'], 0)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_list_and_show_reject_tampered_finding_digest(self):
        run_dir = self.full_flow()
        path = run_dir / 'findings/FIND-001/finding.json'
        original = path.read_bytes()
        finding = json.loads(original)
        finding['title'] = 'Tampered title'
        path.write_text(json.dumps(finding, ensure_ascii=False, indent=2)
                        + '\n', encoding='utf-8')
        try:
            for args in (('list',), ('show', 'FIND-001')):
                reply = self.call(*args, code=3)
                self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
                self.assertFalse(reply['success'])
        finally:
            path.write_bytes(original)
        self.assertEqual(self.call('list')['data']['total'], 1)
        self.assertEqual(self.call('show', 'FIND-001')['data']['finding']
                         ['id'], 'FIND-001')
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_validate_detects_unreferenced_archive_and_duplicate_bad_reference(self):
        run_dir = self.full_flow()
        # A valid but unreferenced archive is allowed (history/review style).
        self.archive_static(record_id='STATIC-OLD')
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.call('report')
        self.assertTrue(self.call('validate')['data']['valid'])

        # A corrupted extra archive is always an integrity failure.
        bad = run_dir / 'evidence/BROKEN-001'
        bad.mkdir()
        (bad / 'record.json').write_text('{', encoding='utf-8')
        try:
            reply = self.call('validate', code=3)
            self.assertIn('EVIDENCE_ARCHIVE_INVALID',
                          {item['code'] for item in reply['data']['errors']})
        finally:
            import shutil
            shutil.rmtree(bad)
        self.assertTrue(self.call('validate')['data']['valid'])


class ReportExportTests(ResumeCliTestCase):
    @staticmethod
    def embedded_payload(html_text):
        marker = '<script type="application/json" data-rows>'
        start = html_text.index(marker) + len(marker)
        end = html_text.index('</script>', start)
        return json.loads(html_text[start:end].strip())

    def full_report(self, count=1):
        run_dir = self.init_with_findings(count)
        for index in range(count):
            number = index + 1
            self.complete_finding(f'FIND-{number:03d}',
                                  observation=REPRODUCED_OBSERVATION)
        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        return run_dir

    def test_report_projects_allowlisted_safe_rows_from_trusted_state_only(self):
        run_dir = self.init_with_findings(
            2, descriptions=['DESCRIPTION SENTINEL ONE', 'DESCRIPTION SENTINEL TWO'])
        self.complete_finding('FIND-001')
        report = self.call('report')
        data = report['data']
        self.assertFalse(data['complete'])
        self.assertEqual(data['incomplete'], 1)
        self.assertEqual(data['verdict_distribution'], {
            'CONFIRMED': 1, 'LIKELY_TRUE': 0, 'INCONCLUSIVE': 0,
            'LIKELY_FALSE': 0, 'FALSE_POSITIVE': 0})
        self.assertEqual(data['confirmation_types'], {
            'STATIC_ONLY': 0, 'DYNAMIC_ONLY': 0, 'BOTH': 1, 'NONE': 0})
        self.assertEqual(data['row_ids'], ['FIND-001', 'FIND-002'])
        self.assertEqual(data['row_count'], 2)

        summary_path = run_dir / 'reports/summary.json'
        summary_text = summary_path.read_text('utf-8')
        envelope = json.loads(summary_text)
        self.assertEqual(envelope['summary'], data['summary'])
        rows = envelope['rows']
        self.assertEqual([row['id'] for row in rows],
                         ['FIND-001', 'FIND-002'])
        self.assertEqual(rows[0]['final_verdict'], 'CONFIRMED')
        self.assertEqual(rows[0]['confirmation_type'], 'BOTH')
        self.assertEqual(rows[0]['confidence'], 'HIGH')
        self.assertEqual(rows[0]['static_verdict'], 'CONFIRMED')
        self.assertEqual(rows[0]['dynamic_verdict'], 'REPRODUCED')
        self.assertIn('evidence/STATIC-001/record.json',
                      rows[0]['evidence_refs'])
        self.assertIn('evidence/DYNAMIC-001/record.json',
                      rows[0]['evidence_refs'])
        self.assertEqual(rows[0]['evidence_record_ids']['static'],
                         'STATIC-001')
        self.assertEqual(rows[0]['review_record_ids'], [])
        # No trusted verdict: truthful incomplete row, no fallback fields.
        self.assertNotIn('final_verdict', rows[1])
        self.assertNotIn('confirmation_type', rows[1])
        self.assertNotIn('confidence', rows[1])
        for row in rows:
            self.assertTrue(set(row) <= set(cli_reports.PUBLIC_ROW_FIELDS),
                            sorted(set(row) - set(cli_reports.PUBLIC_ROW_FIELDS)))
            self.assertNotIn('description', row)
            self.assertNotIn('text', row)
            self.assertNotIn('original_text', row)
            self.assertNotIn('basis', row)
        # Raw report text, evidence prose and log contents are never projected.
        for forbidden in ('DESCRIPTION SENTINEL ONE', 'DESCRIPTION SENTINEL TWO',
                          'Synthetic supporting fact.',
                          'Synthetic static review reason.',
                          'synthetic dynamic log', 'synthetic review notes',
                          'synthetic static evidence'):
            self.assertNotIn(forbidden, summary_text)

        md = (run_dir / 'reports/summary.md').read_text('utf-8')
        html = (run_dir / 'reports/summary.html').read_text('utf-8')
        embedded = self.embedded_payload(html)
        self.assertEqual(embedded['rows'], rows)
        self.assertEqual(embedded['summary'], envelope['summary'])
        for text in (md, html):
            self.assertIn('FIND-001', text)
            self.assertIn('FIND-002', text)
        self.assertIn('- Unique primaries: 2', md)
        self.assertIn('- Incomplete: 1', md)
        self.assertIn('- CONFIRMED: 1', md)
        self.assertIn('- BOTH: 1', md)

        # Finishing the second finding makes the old report stale and the
        # next report complete without any rerun of evidence.
        final = self.complete_finding(
            'FIND-002', observation=STATIC_ONLY_OBSERVATION)
        self.assertEqual(final['data']['basis'], 'STATIC_ONLY')
        fixed = self.call('report')
        self.assertTrue(fixed['data']['complete'])
        self.assertEqual(fixed['data']['incomplete'], 0)
        self.assertEqual(fixed['data']['verdict_distribution']['CONFIRMED'], 2)
        self.assertEqual(fixed['data']['confirmation_types']['STATIC_ONLY'], 1)
        self.assertEqual(fixed['data']['confirmation_types']['BOTH'], 1)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_report_include_description_is_an_explicit_safe_opt_in(self):
        run_dir = self.init_with_findings(
            1, descriptions=['DESCRIPTION SENTINEL OPT IN'])
        self.complete_finding('FIND-001')
        default = self.call('report')
        self.assertTrue(default['data']['complete'])
        text = (run_dir / 'reports/summary.json').read_text('utf-8')
        self.assertNotIn('DESCRIPTION SENTINEL OPT IN', text)
        self.assertTrue(self.call('validate')['data']['valid'])

        opted = self.call('report', '--include-description')
        row = json.loads((run_dir / 'reports/summary.json').read_text(
            'utf-8'))['rows'][0]
        self.assertEqual(row['description'], 'DESCRIPTION SENTINEL OPT IN')
        self.assertTrue(self.call('validate')['data']['valid'])

        # Switching back removes the description again.
        self.call('report')
        row = json.loads((run_dir / 'reports/summary.json').read_text(
            'utf-8'))['rows'][0]
        self.assertNotIn('description', row)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_report_rerender_only_keeps_evidence_judge_and_import_versions(self):
        run_dir = self.full_report(1)
        state_path = run_dir / 'state.json'
        doc = self.read_state()
        versions = {
            stage: doc['findings']['FIND-001']['stages'][stage][
                'evidence_version']
            for stage in ('static', 'dynamic', 'judge')
        }
        import_bytes = (run_dir / 'import.json').read_bytes()
        finding_bytes = (run_dir / 'findings/FIND-001/finding.json').read_bytes()
        record_bytes = (run_dir / 'evidence/STATIC-001/record.json').read_bytes()
        verdict_bytes = (run_dir / 'findings/FIND-001/verdict.json').read_bytes()
        tree = self.tree_hashes(self.workspace)

        again = self.call('report')
        self.assertFalse(again['data']['changed'])
        self.assertEqual(self.tree_hashes(self.workspace), tree)
        self.assertEqual(
            (run_dir / 'import.json').read_bytes(), import_bytes)
        self.assertEqual(
            (run_dir / 'findings/FIND-001/finding.json').read_bytes(),
            finding_bytes)
        self.assertEqual(
            (run_dir / 'evidence/STATIC-001/record.json').read_bytes(),
            record_bytes)
        self.assertEqual(
            (run_dir / 'findings/FIND-001/verdict.json').read_bytes(),
            verdict_bytes)

        doc = self.read_state()
        state.rerun(doc, 'FIND-001', 'report', path=state_path)
        reset = self.read_state()
        self.assertEqual(reset['findings']['FIND-001']['stages']['report']
                         ['status'], 'PENDING')
        for stage in ('static', 'dynamic', 'judge'):
            self.assertEqual(
                reset['findings']['FIND-001']['stages'][stage][
                    'evidence_version'], versions[stage])
        pending = self.call('resume')
        self.assertEqual(
            [(item['finding_id'], item['stage'])
             for item in pending['data']['ready']],
            [('FIND-001', 'report')])
        self.assertTrue(self.call('validate')['data']['valid'])

        refreshed = self.call('report')
        self.assertTrue(refreshed['data']['changed'])
        final = self.read_state()
        for stage in ('static', 'dynamic', 'judge'):
            self.assertEqual(
                final['findings']['FIND-001']['stages'][stage][
                    'evidence_version'], versions[stage])
        self.assertGreater(
            final['findings']['FIND-001']['stages']['report'][
                'evidence_version'],
            self.read_state()['findings']['FIND-001']['stages']['report'][
                'evidence_version'] - 1)
        self.assertEqual((run_dir / 'import.json').read_bytes(), import_bytes)
        self.assertEqual(
            (run_dir / 'findings/FIND-001/verdict.json').read_bytes(),
            verdict_bytes)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_report_rolls_back_files_and_state_when_state_save_fails(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        self.archive_dynamic()
        self.call('verdict', 'FIND-001')
        state_path = run_dir / 'state.json'
        state_before = state_path.read_bytes()
        failing = self.crash_script('report-fail.py', [
            '_real_save = state.save',
            'def _failing_save(path, value):',
            "    if str(path).replace('\\\\', '/').endswith('/state.json'):",
            "        raise OSError('injected report failure')",
            '    return _real_save(path, value)',
            'state.save = _failing_save',
        ])
        # rtc.main inside the script returns 4; it is not a crash.
        process = invoke(self.project, 'report', script=failing,
                         env=self.env)
        self.assertEqual(process.returncode, 4, process.stdout)
        reply = reply_from(process, code=4)
        self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(state_path.read_bytes(), state_before)
        for name in ('summary.json', 'summary.md', 'summary.html',
                     'manifest.json'):
            self.assertFalse((run_dir / 'reports' / name).exists(), name)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_report_rolls_back_previous_report_on_failure_after_state_write(self):
        run_dir = self.full_report(1)
        state_path = run_dir / 'state.json'
        doc = self.read_state()
        state.rerun(doc, 'FIND-001', 'report', path=state_path)
        # Make the previous on-disk report deliberately different so a
        # rollback is observable.
        (run_dir / 'reports/summary.md').write_bytes(b'previous report bytes\n')
        previous = {path.name: path.read_bytes()
                    for path in (run_dir / 'reports').iterdir()}
        state_before = state_path.read_bytes()
        failing = self.crash_script('report-fail-after.py', [
            '_real_save = state.save',
            'def _failing_save(path, value):',
            "    if str(path).replace('\\\\', '/').endswith('/state.json'):",
            '        _real_save(path, value)',
            "        raise OSError('injected after write')",
            '    return _real_save(path, value)',
            'state.save = _failing_save',
        ])
        process = invoke(self.project, 'report', script=failing,
                         env=self.env)
        self.assertEqual(process.returncode, 4, process.stdout)
        self.assertEqual(state_path.read_bytes(), state_before)
        for name, data in previous.items():
            self.assertEqual((run_dir / 'reports' / name).read_bytes(), data)
        fixed = self.call('report')
        self.assertTrue(fixed['data']['changed'])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_report_refuses_corrupt_state_and_symlinked_targets(self):
        run_dir = self.full_report(1)
        record_path = run_dir / 'evidence/STATIC-001/record.json'
        original_record = record_path.read_bytes()
        record_path.write_bytes(original_record + b' ')
        before = self.tree_hashes(self.workspace)
        refused = self.call('report', code=3)
        self.assertEqual(refused['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        record_path.write_bytes(original_record)

        summary = run_dir / 'reports/summary.json'
        original_summary = summary.read_bytes()
        outside = self.root / 'outside-report.json'
        outside.write_bytes(b'outside original\n')
        summary.unlink()
        summary.symlink_to(outside)
        try:
            refused = self.call('report', code=3)
            self.assertEqual(outside.read_bytes(), b'outside original\n')
            self.assertEqual(self.call('validate', code=3)['data']['valid'],
                             False)
        finally:
            summary.unlink()
            summary.write_bytes(original_summary)
        fixed = self.call('report')
        self.assertTrue(fixed['success'])
        self.assertTrue(self.call('validate')['data']['valid'])

        # A symlinked reports directory escaping the run is also rejected.
        reports = run_dir / 'reports'
        moved = run_dir / 'reports-moved'
        reports.rename(moved)
        outside_dir = self.root / 'outside-reports'
        outside_dir.mkdir()
        reports.symlink_to(outside_dir, target_is_directory=True)
        try:
            refused = self.call('report', code=3)
            self.assertEqual(list(outside_dir.iterdir()), [])
        finally:
            reports.unlink()
            moved.rename(reports)
        self.assertTrue(self.call('report')['success'])

    def test_report_with_no_findings_is_an_empty_truthful_summary(self):
        reply = self.call('init')
        self.run_dir = Path(reply['data']['run_dir'])
        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        self.assertEqual(report['data']['row_count'], 0)
        self.assertEqual(report['data']['summary']['total_records'], 0)
        self.assertTrue(self.call('validate')['data']['valid'])


class ImportRecoveryTests(ResumeCliTestCase):
    def prepare_import(self):
        reply = self.call('init')
        self.run_dir = Path(reply['data']['run_dir'])
        issues = [{'description': 'Synthetic imported claim.'}]
        self.write_text('report.json', json.dumps({'issues': issues}))
        self.mapping = json.dumps([{
            'pointer': '/issues/0/description',
            'path': 'src/example.c', 'start_line': 12, 'type': 'CWE-787',
            'cwe': ['CWE-787'], 'severity': 'HIGH', 'rule_id': 'R-1',
            'version': 'v1', 'function': 'parse',
        }])
        return self.run_dir

    def import_args(self):
        return ('import', '--format', 'json', '--file', 'report.json',
                '--mapping', self.mapping)

    def finish_import(self):
        retry = self.call(*self.import_args())
        self.assertEqual(retry['data']['total'], 1)
        self.assertEqual(retry['data']['finding_ids'], ['FIND-001'])
        again = self.call(*self.import_args())
        self.assertEqual(again['data']['finding_ids'], ['FIND-001'])
        listed = self.call('list')
        self.assertEqual(listed['data']['total'], 1)
        self.assertEqual(listed['data']['items'][0]['id'], 'FIND-001')
        validated = self.call('validate')
        self.assertTrue(validated['data']['valid'], validated['data']['errors'])
        return retry

    def test_import_crash_during_staging_retry_succeeds(self):
        self.prepare_import()
        unknown = self.run_dir / '.import-notours'
        unknown.mkdir()
        (unknown / 'user.txt').write_text('user data\n', encoding='utf-8')
        user_file = self.run_dir / 'user-notes.txt'
        user_file.write_text('mine\n', encoding='utf-8')
        script = self.crash_script('import-stage-crash.py', [
            '_orig = cli_intake._stage_artifacts',
            'def _dying(staging, artifacts):',
            '    _orig(staging, artifacts)',
            '    os._exit(9)',
            'cli_intake._stage_artifacts = _dying',
        ])
        self.crash_invoke(script, *self.import_args())
        leftovers = list(self.run_dir.glob('.import-*'))
        self.assertTrue(any(item.is_dir() for item in leftovers))
        self.finish_import()
        self.assertTrue(unknown.is_dir())
        self.assertEqual((unknown / 'user.txt').read_text('utf-8'),
                         'user data\n')
        self.assertEqual(user_file.read_text('utf-8'), 'mine\n')
        self.assertEqual(
            [item.name for item in self.run_dir.glob('.import-*')],
            ['.import-notours'])
        # The journal is gone and state now matches the import.
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())

    def test_import_crash_after_partial_install_retry_succeeds(self):
        self.prepare_import()
        script = self.crash_script('import-partial-crash.py', [
            '_orig = cli_intake._install_artifacts',
            'def _dying(staging, run_dir, artifacts, installed, created_dirs):',
            '    _orig(staging, run_dir, artifacts[:2], installed, created_dirs)',
            '    os._exit(9)',
            'cli_intake._install_artifacts = _dying',
        ])
        self.crash_invoke(script, *self.import_args())
        self.assertTrue((self.run_dir / 'input/report.json').exists())
        self.assertTrue((self.run_dir / 'input/mapping.json').exists())
        self.assertFalse((self.run_dir / 'import.json').exists())
        self.assertEqual(self.read_state()['findings'], {})
        # A direct retry (without a separate resume call) repairs the partial
        # install from the ownership journal and imports cleanly.
        self.finish_import()
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertFalse((self.run_dir / '.import-').exists())

    def test_import_crash_after_import_record_before_state_retry_succeeds(self):
        self.prepare_import()
        script = self.die_on_state_save(name='import-record-before-state.py')
        self.crash_invoke(script, *self.import_args())
        self.assertTrue((self.run_dir / 'import.json').exists())
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(self.read_state()['findings'], {})
        self.finish_import()
        saved = self.read_state()
        self.assertEqual(list(saved['findings']), ['FIND-001'])
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        # Final import ids are stable across the repair and later retries.
        self.assertEqual(self.call('list')['data']['items'][0]['id'],
                         'FIND-001')

    def test_import_crash_after_state_save_before_marker_removal_retry_succeeds(self):
        self.prepare_import()
        script = self.die_on_state_save(after=True)
        self.crash_invoke(script, *self.import_args())
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.finish_import()
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())

    def test_resume_adopts_complete_import_transaction_before_state_save(self):
        self.prepare_import()
        script = self.die_on_state_save(name='import-adopt-resume.py')
        self.crash_invoke(script, *self.import_args())
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        kinds = [item['kind'] for item in resumed['data']['repairs']]
        self.assertIn('import_adopt', kinds)
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertTrue(self.call('validate')['data']['valid'])
        retried = self.call(*self.import_args())
        self.assertEqual(retried['data']['finding_ids'], ['FIND-001'])
        self.assertEqual(self.call('list')['data']['total'], 1)

    def test_resume_finalizes_marker_when_state_and_record_already_match(self):
        self.prepare_import()
        script = self.die_on_state_save(after=True, name='import-finalize.py')
        self.crash_invoke(script, *self.import_args())
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        kinds = [item['kind'] for item in resumed['data']['repairs']]
        self.assertIn('import_finalize', kinds)
        self.assertFalse(resumed['data']['changed'])
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertTrue(self.call('validate')['data']['valid'])

    def interrupted_at_import_record(self):
        """Commit the import artifacts and journal but not the state save."""
        self.prepare_import()
        script = self.die_on_state_save(name='import-interrupted.py')
        self.crash_invoke(script, *self.import_args())
        self.assertTrue((self.run_dir / 'import.json').exists())
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(self.read_state()['findings'], {})

    def test_import_retry_adoption_crash_before_state_save_keeps_marker(self):
        self.interrupted_at_import_record()
        script = self.die_on_state_save(name='import-adopt-before-save.py')
        self.crash_invoke(script, *self.import_args())
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(self.read_state()['findings'], {})
        self.finish_import()
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])

    def test_import_retry_adoption_save_failure_keeps_journal_for_retry(self):
        self.interrupted_at_import_record()
        script = self.raise_on_state_save(name='import-adopt-raise.py')
        process = invoke(self.project, *self.import_args(), script=script,
                         env=self.env)
        self.assertEqual(process.returncode, 4, (process.stdout, process.stderr))
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(self.read_state()['findings'], {})
        self.finish_import()
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())

    def test_import_retry_finalizes_marker_after_adoption_state_save_crash(self):
        self.interrupted_at_import_record()
        script = self.die_on_state_save(after=True,
                                        name='import-adopt-after-save.py')
        self.crash_invoke(script, *self.import_args())
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.finish_import()
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])

    def test_resume_adoption_crash_before_state_save_keeps_marker(self):
        self.interrupted_at_import_record()
        script = self.die_on_state_save(name='resume-adopt-before-save.py')
        self.crash_invoke(script, 'resume')
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        self.assertEqual(self.read_state()['findings'], {})
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertIn('import_adopt',
                      [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_resume_adoption_crash_after_state_save_finalizes_on_retry(self):
        self.interrupted_at_import_record()
        script = self.die_on_state_save(after=True,
                                        name='resume-adopt-after-save.py')
        self.crash_invoke(script, 'resume')
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.assertTrue((self.run_dir / '.import-transaction.json').exists())
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertIn('import_finalize',
                      [item['kind'] for item in resumed['data']['repairs']])
        self.assertFalse((self.run_dir / '.import-transaction.json').exists())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_finalize_import_transaction_requires_state_durable_on_disk(self):
        self.interrupted_at_import_record()
        run_dir = self.run_dir
        doc = self.read_state()
        recovery = cli_intake.recover_import_transaction(run_dir, doc)
        self.assertEqual(recovery['status'], 'adopt')
        self.assertTrue(recovery['changed'])
        marker = run_dir / '.import-transaction.json'
        # Adoption is only in memory here: the saved state is still pristine,
        # so the journal must stay and validate must not accept a finalize.
        self.assertTrue(marker.is_file())
        self.assertFalse(
            cli_intake.finalize_import_transaction(run_dir, doc))
        self.assertTrue(marker.is_file())
        self.assertEqual(self.read_state()['findings'], {})
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertEqual(list(self.read_state()['findings']), ['FIND-001'])
        self.assertFalse(marker.exists())
        self.assertTrue(self.call('validate')['data']['valid'])


class ArchiveRecoveryTests(ResumeCliTestCase):
    def test_resume_adopts_validated_archive_renamed_before_state_save(self):
        run_dir = self.init_with_findings(2)
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        record = self.static_record(record_id='STATIC-002',
                                    finding_id='FIND-002')
        path = self.write_record(record)
        script = self.die_on_state_save(name='archive-crash.py')
        self.crash_invoke(script, 'evidence', 'FIND-002', '--file',
                          str(path.relative_to(self.project)))
        self.assertTrue((run_dir / 'evidence/STATIC-002/record.json').is_file())
        before = self.read_state()
        self.assertEqual(before['findings']['FIND-002']['stages']['static']
                         ['status'], 'PENDING')
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        repairs = [item for item in resumed['data']['repairs']
                   if item['kind'] == 'evidence_adopt']
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0]['record_id'], 'STATIC-002')
        self.assertEqual(repairs[0]['finding_id'], 'FIND-002')
        saved = self.read_state()
        self.assertEqual(saved['findings']['FIND-002']['stages']['static']
                         ['status'], 'COMPLETED')
        self.assertEqual(saved['findings']['FIND-002']['stages']['static']
                         ['evidence']['record_id'], 'STATIC-002')
        self.assertTrue(self.call('validate')['data']['valid'])
        resubmit = self.call('evidence', 'FIND-002', '--file',
                             str(path.relative_to(self.project)))
        self.assertTrue(resubmit['data']['idempotent'])
        self.assertFalse(resubmit['data']['changed'])

    def test_resume_sweeps_owned_evidence_staging_but_keeps_unsafe_links(self):
        run_dir = self.init_with_finding()
        stale = run_dir / '.evidence-stale'
        stale.mkdir()
        (stale / 'partial').write_text('partial\n', encoding='utf-8')
        self.write_evidence_owner(stale)
        outside = self.root / 'outside-dir'
        outside.mkdir()
        (outside / 'keep.txt').write_text('keep\n', encoding='utf-8')
        link = run_dir / '.evidence-link'
        link.symlink_to(outside, target_is_directory=True)
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        kinds = [item['kind'] for item in resumed['data']['repairs']]
        self.assertIn('evidence_staging_cleanup', kinds)
        self.assertFalse(stale.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual((outside / 'keep.txt').read_text('utf-8'), 'keep\n')

    @staticmethod
    def write_evidence_owner(path):
        (Path(path) / cli_review.EVIDENCE_STAGING_OWNER_FILENAME).write_text(
            json.dumps({'version': cli_review.EVIDENCE_STAGING_OWNER_VERSION,
                        'purpose': cli_review.EVIDENCE_STAGING_PURPOSE}),
            encoding='utf-8')
        return path

    def test_resume_preserves_foreign_allowed_layout_staging_without_owner(self):
        run_dir = self.init_with_finding()
        foreign_import = run_dir / '.import-foreign'
        foreign_import.mkdir()
        (foreign_import / 'import.json').write_text('{}\n', encoding='utf-8')
        (foreign_import / 'input').mkdir()
        (foreign_import / 'input/report.json').write_text('{}')
        foreign_evidence = run_dir / '.evidence-foreign'
        foreign_evidence.mkdir()
        (foreign_evidence / 'record.json').write_bytes(b'{}')
        (foreign_evidence / 'manifest.json').write_bytes(b'{}')
        (foreign_evidence / 'blobs').mkdir()
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertTrue(foreign_import.is_dir())
        self.assertTrue((foreign_import / 'input/report.json').is_file())
        self.assertTrue(foreign_evidence.is_dir())
        self.assertTrue((foreign_evidence / 'record.json').is_file())
        self.assertEqual(
            [item for item in resumed['data']['repairs']
             if item['kind'] in ('import_staging_cleanup',
                                 'evidence_staging_cleanup')], [])

    def _lost_branch(self, lost):
        run_dir = self.init_with_finding()
        self.archive_static()
        self.archive_dynamic()
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.assertTrue(self.call('report')['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])
        before = self.read_state()
        other = 'dynamic' if lost == 'static' else 'static'
        other_before = before['findings']['FIND-001']['stages'][other]
        other_id = 'DYNAMIC-001' if other == 'dynamic' else 'STATIC-001'
        record_id = 'STATIC-001' if lost == 'static' else 'DYNAMIC-001'
        shutil.rmtree(run_dir / 'evidence' / record_id)
        missing = self.call('validate', code=3)
        self.assertIn('EVIDENCE_ARCHIVE_MISSING',
                      {item['code'] for item in missing['data']['errors']})

        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        repairs = [item for item in resumed['data']['repairs']
                   if item['kind'] == 'evidence_lost']
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0]['record_id'], record_id)
        self.assertEqual(repairs[0]['stage'], lost)
        saved = self.read_state()
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages[lost]['status'], 'PENDING')
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        # The unaffected branch is preserved byte-for-byte in state and its
        # archive remains in place.
        self.assertEqual(stages[other], other_before)
        self.assertEqual(stages[other]['status'], 'COMPLETED')
        self.assertEqual(stages[other]['evidence']['record_id'], other_id)
        self.assertTrue(
            (run_dir / 'evidence' / other_id / 'record.json').is_file())
        lost_before = before['findings']['FIND-001']['stages'][lost]['evidence']
        self.assertEqual(saved['lost_evidence'], [{
            'finding_id': 'FIND-001',
            'stage': lost,
            'record_id': record_id,
            'record_sha256': lost_before['record_sha256'],
            'manifest_sha256': lost_before['manifest_sha256'],
            'reason': 'archive_missing',
        }])
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())
        # Only the now-stale report remains invalid; it can be rebuilt as
        # truthful incomplete output.
        after = self.call('validate', code=3)
        self.assertTrue(
            all(item['check'].startswith('report.')
                for item in after['data']['errors']),
            after['data']['errors'])
        self.assertIn('REPORT_STALE',
                      {item['code'] for item in after['data']['errors']})
        rebuilt = self.call('report')
        self.assertFalse(rebuilt['data']['complete'])
        self.assertEqual(rebuilt['data']['incomplete'], 1)
        self.assertTrue(self.call('validate')['data']['valid'])

        # A new record id for the lost branch restores the complete run; the
        # old tombstone keeps validating the intentionally retired history.
        if lost == 'static':
            self.archive_static(record_id='STATIC-002')
        else:
            self.archive_dynamic(record_id='DYNAMIC-002')
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.assertTrue(self.call('report')['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])
        self.assertEqual(
            self.read_state()['findings']['FIND-001']['stages'][other]
            ['evidence']['record_id'], other_id)

    def test_resume_resets_only_branch_with_deleted_static_archive(self):
        self._lost_branch('static')

    def test_resume_resets_only_branch_with_deleted_dynamic_archive(self):
        self._lost_branch('dynamic')

    def test_resume_does_not_replace_current_archive_with_older_valid_one(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        replaced = self.archive_static(record_id='STATIC-002')
        self.assertTrue(replaced['data']['changed'])
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertEqual(
            [item['kind'] for item in resumed['data']['repairs']
             if item['kind'] == 'evidence_adopt'], [])
        saved = self.read_state()
        self.assertEqual(saved['findings']['FIND-001']['stages']['static']
                         ['evidence']['record_id'], 'STATIC-002')
        self.assertTrue((run_dir / 'evidence/STATIC-001/record.json').is_file())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_resume_adopts_orphan_judge_verdict_and_validates(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        self.archive_dynamic()
        script = self.die_on_state_save(name='verdict-crash.py')
        self.crash_invoke(script, 'verdict', 'FIND-001')
        self.assertTrue((run_dir / 'findings/FIND-001/verdict.json').is_file())
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['judge']['status'], 'PENDING')
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertIn('judge_adopt',
                      [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['judge']['status'], 'COMPLETED')
        self.assertTrue(self.call('validate')['data']['valid'])
        report = self.call('report')
        self.assertTrue(report['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])


class FingerprintTests(ResumeCliTestCase):
    def git(self, *args):
        return subprocess.run(
            ['git', '-C', str(self.project), *args], check=True,
            capture_output=True, text=True).stdout

    def make_git_repo(self):
        import shutil
        if shutil.which('git') is None:
            self.skipTest('git is not available')
        (self.project / '.gitignore').write_text(
            '/.report-to-crash-verify/\n', encoding='utf-8')
        (self.project / 'src').mkdir(exist_ok=True)
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v1;\n', encoding='utf-8')
        self.git('init', '-q')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'Test')
        self.git('add', '-A')
        self.git('commit', '-qm', 'initial source')
        return self.git('rev-parse', 'HEAD').strip()

    def collect_current(self):
        return cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project)))

    def test_unknown_baseline_stays_unbound_and_never_fabricates(self):
        self.init_with_finding()
        context = run_store.locate_run(project=str(self.project))
        self.assertIsNone(cli_fingerprints.collect(context))
        result = cli_fingerprints.bind(context)
        self.assertFalse(result['bound'])
        self.assertFalse(result['changed'])
        self.assertIsNone(self.read_state()['fingerprint'])
        self.assertFalse(result['fingerprint'])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_git_baseline_round_trip_and_baseline_change_invalidates_downstream(self):
        head = self.make_git_repo()
        # Keep evidence input files outside the source checkout for this test:
        # files written inside it after binding are real working-tree changes.
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        context = run_store.locate_run(project=str(self.project))
        fingerprint = cli_fingerprints.collect(context)
        self.assertIsNotNone(fingerprint)
        self.assertEqual(fingerprint['source_revision'], head)
        self.assertEqual(fingerprint['input_report_digest'],
                         self.read_json(run_dir / 'import.json')[
                             'import_digest'])
        for key in ('working_tree_digest', 'build_config_digest',
                    'environment_digest', 'skill_version', 'config_version'):
            self.assertTrue(isinstance(fingerprint[key], str)
                            and fingerprint[key], key)

        bound = cli_fingerprints.bind(context)
        self.assertTrue(bound['bound'])
        self.assertTrue(bound['changed'])
        self.assertEqual(self.read_state()['fingerprint'], fingerprint)
        self.assertEqual(cli_fingerprints.collect(context), fingerprint)

        # Completing the whole flow, including workspace writes, must not
        # perturb the baseline because tool output is excluded.
        self.archive_static()
        self.archive_dynamic()
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.call('report')
        self.assertTrue(self.call('validate')['data']['valid'])
        self.assertEqual(cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project))), fingerprint)
        (run_dir / '.report-to-crash-verify-junk').write_text(
            'tool output\n', encoding='utf-8')
        (self.project / '.report-to-crash-verify' / 'junk.txt').write_text(
            'tool output\n', encoding='utf-8')
        self.assertEqual(cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project))), fingerprint)

        # A relevant untracked source file is covered by the digest.
        new_source = self.project / 'src' / 'new.c'
        new_source.write_text('int untracked_source;\n', encoding='utf-8')
        changed_untracked = cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project)))
        self.assertNotEqual(
            changed_untracked['working_tree_digest'],
            fingerprint['working_tree_digest'])
        new_source.unlink()

        # A tracked source change makes the old evidence/verdict/report stale.
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v2;\n', encoding='utf-8')
        current = cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project)))
        self.assertEqual(current['source_revision'], head)
        self.assertNotEqual(current['working_tree_digest'],
                            fingerprint['working_tree_digest'])
        old_verdict_sha = self.read_json(
            run_dir / 'findings/FIND-001/verdict.json')['verdict']
        old_verdict_bytes = (run_dir / 'findings/FIND-001/verdict.json').read_bytes()
        refreshed = cli_fingerprints.refresh(project=str(self.project))
        self.assertTrue(refreshed['changed'])
        self.assertTrue(refreshed['bound'])
        self.assertEqual(self.read_state()['fingerprint'], current)
        saved = self.read_state()
        for stage in ('static', 'dynamic', 'judge', 'report'):
            self.assertEqual(saved['findings']['FIND-001']['stages'][stage]
                             ['status'], 'PENDING')
        # Completed evidence is preserved (history + archives), not deleted.
        for stage in ('static', 'dynamic'):
            self.assertTrue(saved['findings']['FIND-001']['stages'][stage]
                            ['history'], stage)
        self.assertTrue((run_dir / 'evidence/STATIC-001/record.json').is_file())
        self.assertTrue((run_dir / 'evidence/DYNAMIC-001/record.json').is_file())
        self.assertFalse((run_dir / 'findings/FIND-001/verdict.json').exists())
        old_hash = sha256_hex(old_verdict_bytes)
        history = (run_dir / f'findings/FIND-001/history/verdict-{old_hash}.json')
        self.assertTrue(history.is_file())

        # A stale report is not trusted; the report command can truthfully
        # rebuild an incomplete view from the invalidated state.
        stale = self.call('validate', code=3)
        self.assertIn('REPORT_STALE',
                      {item['code'] for item in stale['data']['errors']})
        rebuilt = self.call('report')
        self.assertFalse(rebuilt['data']['complete'])
        self.assertEqual(rebuilt['data']['incomplete'], 1)
        self.assertTrue(self.call('validate')['data']['valid'])

        # Restoring the tracked source restores the original real baseline.
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v1;\n', encoding='utf-8')
        self.assertEqual(cli_fingerprints.collect(
            run_store.locate_run(project=str(self.project))), fingerprint)

    def test_refresh_is_a_noop_for_unknown_current_inputs_or_equal_baseline(self):
        self.make_git_repo()
        self.init_with_finding()
        context = run_store.locate_run(project=str(self.project))
        self.assertTrue(cli_fingerprints.bind(context)['bound'])
        before = self.tree_hashes(self.workspace)
        unchanged = cli_fingerprints.refresh(project=str(self.project))
        self.assertFalse(unchanged['changed'])
        self.assertEqual(unchanged['fingerprint'],
                         self.read_state()['fingerprint'])
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_bind_refuses_a_run_that_already_recorded_a_stage(self):
        self.make_git_repo()
        self.init_with_finding()
        self.archive_static()
        context = run_store.locate_run(project=str(self.project))
        refused = cli_fingerprints.bind(context)
        self.assertFalse(refused['bound'])
        self.assertFalse(refused['changed'])
        self.assertIsNone(self.read_state()['fingerprint'])

    def test_cli_fingerprint_show_unbound_and_bind_refuses_without_git(self):
        self.init_with_finding()
        shown = self.call('fingerprint', 'show')
        self.assertEqual(shown['data']['fingerprint_mode'], 'unbound')
        self.assertIsNone(shown['data']['fingerprint'])
        self.assertIsNone(shown['data']['current'])
        self.assertFalse(shown['data']['matches'])
        self.assertFalse(shown['data']['stale'])
        bound = self.call('fingerprint', 'bind')
        self.assertFalse(bound['data']['bound'])
        self.assertFalse(bound['data']['changed'])
        self.assertIn('unknown', bound['data']['reason'])
        self.assertIsNone(self.read_state()['fingerprint'])

    def test_stale_bound_baseline_is_refused_and_resume_refreshes_the_run(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        bound = self.call('fingerprint', 'bind')
        self.assertTrue(bound['success'], bound['errors'])
        self.assertTrue(bound['data']['bound'])
        self.assertTrue(bound['data']['changed'])
        first = self.read_state()['fingerprint']

        # show is read-only and reports a matching bound baseline.
        before = self.tree_hashes(self.workspace)
        shown = self.call('fingerprint', 'show')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertEqual(shown['data']['fingerprint_mode'], 'bound')
        self.assertEqual(shown['data']['fingerprint'], first)
        self.assertEqual(shown['data']['current'], first)
        self.assertTrue(shown['data']['matches'])
        self.assertFalse(shown['data']['stale'])

        self.archive_static()
        self.archive_dynamic()
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.assertTrue(self.call('report')['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_verdict_sha = sha256_hex(verdict_path.read_bytes())

        # A real source change makes the stored bound baseline stale.
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v2;\n', encoding='utf-8')
        before = self.tree_hashes(self.workspace)
        stale = self.call('validate', code=3)
        self.assertEqual(self.tree_hashes(self.workspace), before)
        codes = {item['code'] for item in stale['data']['errors']}
        self.assertIn('STATE_BASELINE_STALE', codes)
        self.assertFalse(stale['data']['valid'])
        self.assertEqual(stale['data']['readiness']['fingerprint_mode'],
                         'bound')
        shown = self.call('fingerprint', 'show')
        self.assertTrue(shown['data']['stale'])
        self.assertFalse(shown['data']['matches'])
        self.assertNotEqual(shown['data']['current'], first)
        current = shown['data']['current']

        # report refuses a stale bound run without writing anything.
        before = self.tree_hashes(self.workspace)
        refused = self.call('report', code=3)
        self.assertEqual(refused['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)

        # resume refreshes under lock, invalidates stages and retracts the
        # stale verdict body into content-addressed history.
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        kinds = [item['kind'] for item in resumed['data']['repairs']]
        self.assertIn('baseline_refresh', kinds)
        saved = self.read_state()
        self.assertEqual(saved['fingerprint'], current)
        for stage in ('static', 'dynamic', 'judge', 'report'):
            self.assertEqual(saved['findings']['FIND-001']['stages'][stage]
                             ['status'], 'PENDING')
        self.assertTrue(saved['findings']['FIND-001']['stages']['static']
                        ['history'])
        self.assertFalse(verdict_path.exists())
        self.assertTrue(
            (run_dir
             / f'findings/FIND-001/history/verdict-{old_verdict_sha}.json')
            .is_file())
        after = self.call('validate', code=3)
        self.assertTrue(
            all(item['check'].startswith('report.')
                for item in after['data']['errors']),
            after['data']['errors'])
        self.assertIn('REPORT_STALE',
                      {item['code'] for item in after['data']['errors']})

        # New record ids under the refreshed baseline restore a valid run.
        self.archive_static(record_id='STATIC-002')
        self.archive_dynamic(record_id='DYNAMIC-002')
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.assertTrue(self.call('report')['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])

        # The direct CLI refresh action works, and restoring the source
        # restores the original baseline.
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v1;\n', encoding='utf-8')
        refreshed = self.call('fingerprint', 'refresh')
        self.assertTrue(refreshed['data']['bound'])
        self.assertTrue(refreshed['data']['changed'])
        self.assertEqual(refreshed['data']['previous'], current)
        self.assertEqual(refreshed['data']['fingerprint'], first)
        self.assertEqual(self.read_state()['fingerprint'], first)

    def test_fingerprint_excludes_only_resolved_workspace_not_nested_same_name(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        nested = self.project / 'src' / '.report-to-crash-verify'
        nested.mkdir(parents=True)
        nested_source = nested / 'real_source.c'
        nested_source.write_text('int real_source_v1;\n', encoding='utf-8')
        self.git('add', '-A')
        self.git('commit', '-qm', 'nested tool-named source')
        self.init_with_finding()
        baseline = self.collect_current()
        self.assertIsNotNone(baseline)
        # The actual resolved workspace root stays excluded.
        (self.project / '.report-to-crash-verify' / 'junk.txt').write_text(
            'tool output\n', encoding='utf-8')
        self.assertEqual(self.collect_current(), baseline)
        # A tracked change below a nested same-named directory is source.
        nested_source.write_text('int real_source_v2;\n', encoding='utf-8')
        changed = self.collect_current()
        self.assertIsNotNone(changed)
        self.assertNotEqual(changed['working_tree_digest'],
                            baseline['working_tree_digest'])
        nested_source.write_text('int real_source_v1;\n', encoding='utf-8')
        self.assertEqual(self.collect_current(), baseline)
        # So is an untracked source file below that directory.
        extra = nested / 'extra.c'
        extra.write_text('int untracked_nested;\n', encoding='utf-8')
        with_untracked = self.collect_current()
        self.assertIsNotNone(with_untracked)
        self.assertNotEqual(with_untracked['working_tree_digest'],
                            baseline['working_tree_digest'])
        extra.unlink()
        self.assertEqual(self.collect_current(), baseline)

    def test_unknown_file_content_makes_baseline_unknown_and_refresh_refuses(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        self.init_with_finding()
        bound = self.call('fingerprint', 'bind')
        self.assertTrue(bound['data']['bound'])
        stored = self.read_state()['fingerprint']
        big = self.project / 'src' / 'too_large.c'
        with open(big, 'wb') as handle:
            handle.truncate(64 * 1024 * 1024 + 1)
        self.assertIsNone(self.collect_current())
        refreshed = self.call('fingerprint', 'refresh')
        self.assertTrue(refreshed['data']['bound'])
        self.assertFalse(refreshed['data']['changed'])
        self.assertIn('unknown', refreshed['data']['reason'])
        self.assertEqual(self.read_state()['fingerprint'], stored)
        big.unlink()
        # A tracked deletion is a known absence (not an unknown digest).
        example = self.project / 'src/example.c'
        example.unlink()
        deleted = self.collect_current()
        self.assertIsNotNone(deleted)
        self.assertNotEqual(deleted['working_tree_digest'],
                            stored['working_tree_digest'])
        example.write_text('int synthetic_source_v1;\n', encoding='utf-8')
        self.assertEqual(self.collect_current(), stored)
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            os.chmod(example, 0)
            try:
                self.assertIsNone(self.collect_current())
            finally:
                os.chmod(example, 0o644)

    def test_orphan_archive_created_unbound_is_not_adopted_after_bind(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        record = self.static_record(record_id='STATIC-001')
        path = self.write_record(record)
        script = self.die_on_state_save(name='orphan-unbound.py')
        self.crash_invoke(script, 'evidence', 'FIND-001', '--file', str(path))
        archive = run_dir / 'evidence/STATIC-001'
        self.assertTrue(archive.is_dir())
        manifest_bytes = (archive / 'manifest.json').read_bytes()
        manifest = self.read_json(archive / 'manifest.json')
        self.assertEqual(manifest['fingerprint_mode'], 'unbound')
        self.assertIsNone(manifest['fingerprint'])
        bound = self.call('fingerprint', 'bind')
        self.assertTrue(bound['data']['bound'])
        self.assertTrue(bound['data']['changed'])
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertNotIn('evidence_adopt',
                         [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['static']['status'], 'PENDING')
        # Refusing adoption leaves the orphan archive untouched.
        self.assertEqual((archive / 'manifest.json').read_bytes(),
                         manifest_bytes)
        self.archive_static(record_id='STATIC-002')
        manifest2 = self.read_json(
            run_dir / 'evidence/STATIC-002/manifest.json')
        self.assertEqual(manifest2['fingerprint_mode'], 'bound')
        self.assertEqual(manifest2['fingerprint'],
                         self.read_state()['fingerprint'])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_bound_orphan_archive_from_old_baseline_is_not_adopted_or_restamped(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        self.assertTrue(self.call('fingerprint', 'bind')['data']['bound'])
        first = self.read_state()['fingerprint']
        record = self.static_record(record_id='STATIC-001')
        path = self.write_record(record)
        script = self.die_on_state_save(name='orphan-bound.py')
        self.crash_invoke(script, 'evidence', 'FIND-001', '--file', str(path))
        archive = run_dir / 'evidence/STATIC-001'
        manifest_bytes = (archive / 'manifest.json').read_bytes()
        manifest = self.read_json(archive / 'manifest.json')
        self.assertEqual(manifest['fingerprint_mode'], 'bound')
        self.assertEqual(manifest['fingerprint'], first)

        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v2;\n', encoding='utf-8')
        refreshed = self.call('fingerprint', 'refresh')
        self.assertTrue(refreshed['data']['changed'])
        second = self.read_state()['fingerprint']
        self.assertNotEqual(second, first)
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertNotIn('evidence_adopt',
                         [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['static']['status'], 'PENDING')
        self.assertEqual((archive / 'manifest.json').read_bytes(),
                         manifest_bytes)
        self.assertEqual(self.read_json(archive / 'manifest.json')
                         ['fingerprint'], first)

        self.archive_static(record_id='STATIC-002')
        manifest2 = self.read_json(
            run_dir / 'evidence/STATIC-002/manifest.json')
        self.assertEqual(manifest2['fingerprint'], second)
        self.archive_dynamic()
        self.assertEqual(self.call('verdict', 'FIND-001')['data']['status'],
                         'FINAL')
        self.assertTrue(self.call('report')['data']['complete'])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_resume_refreshes_before_adopting_old_baseline_orphan_verdict(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        self.assertTrue(self.call('fingerprint', 'bind')['data']['bound'])
        first = self.read_state()['fingerprint']
        self.archive_static()
        self.archive_dynamic()
        script = self.die_on_state_save(name='orphan-verdict-bound.py')
        self.crash_invoke(script, 'verdict', 'FIND-001')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        self.assertTrue(verdict_path.is_file())
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['judge']['status'], 'PENDING')
        old_verdict_sha = sha256_hex(verdict_path.read_bytes())
        (self.project / 'src/example.c').write_text(
            'int synthetic_source_v2;\n', encoding='utf-8')
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertNotIn('judge_adopt',
                         [item['kind'] for item in resumed['data']['repairs']])
        saved = self.read_state()
        self.assertNotEqual(saved['fingerprint'], first)
        self.assertEqual(saved['findings']['FIND-001']['stages']['judge']
                         ['status'], 'PENDING')
        self.assertFalse(verdict_path.exists())
        self.assertTrue(
            (run_dir
             / f'findings/FIND-001/history/verdict-{old_verdict_sha}.json')
            .is_file())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_bound_orphan_judge_verdict_at_current_baseline_is_adopted(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        self.assertTrue(self.call('fingerprint', 'bind')['data']['bound'])
        self.archive_static()
        self.archive_dynamic()
        script = self.die_on_state_save(name='orphan-verdict-current.py')
        self.crash_invoke(script, 'verdict', 'FIND-001')
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertIn('judge_adopt',
                      [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['judge']['status'], 'COMPLETED')
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_legacy_archive_without_recorded_baseline_is_never_adopted(self):
        self.make_git_repo()
        self.inputs = self.root / 'fingerprint-inputs'
        run_dir = self.init_with_finding()
        self.assertTrue(self.call('fingerprint', 'bind')['data']['bound'])
        self.archive_static('FIND-001')
        archive_dir = run_dir / 'evidence/STATIC-LEGACY'
        archive_dir.mkdir()
        record = self.read_json(run_dir / 'evidence/STATIC-001/record.json')
        record['id'] = 'STATIC-LEGACY'
        record_bytes = state._serialize(record)
        (archive_dir / 'record.json').write_bytes(record_bytes)
        manifest = self.read_json(run_dir / 'evidence/STATIC-001/manifest.json')
        manifest['record_id'] = 'STATIC-LEGACY'
        manifest['record_sha256'] = sha256_hex(record_bytes)
        manifest['record_size'] = len(record_bytes)
        manifest['record_ref'] = 'evidence/STATIC-LEGACY/record.json'
        refs = []
        for item in manifest['refs']:
            item = dict(item)
            item['blob_ref'] = item['blob_ref'].replace(
                'STATIC-001', 'STATIC-LEGACY')
            refs.append(item)
        manifest['refs'] = refs
        (archive_dir / 'blobs').mkdir()
        for blob in (run_dir / 'evidence/STATIC-001/blobs').iterdir():
            (archive_dir / 'blobs' / blob.name).write_bytes(blob.read_bytes())
        # Legacy manifests have neither baseline key.
        manifest.pop('fingerprint_mode')
        manifest.pop('fingerprint')
        (archive_dir / 'manifest.json').write_bytes(state._serialize(manifest))
        # Keep only the legacy orphan so adoption cannot pick the original
        # current-baseline archive instead.
        shutil.rmtree(run_dir / 'evidence/STATIC-001')
        # Put the stage back to the pristine pre-commit shape.
        state_path = run_dir / 'state.json'
        doc = self.read_state()
        doc['findings']['FIND-001']['stages']['static'] = {
            'status': 'PENDING', 'attempt': 0, 'evidence_version': 0,
            'fingerprint': None, 'evidence': None, 'error': None,
            'history': []}
        state.save(state_path, doc)
        self.assertTrue(cli_review._inspect_archive(
            run_dir, 'STATIC-LEGACY')['valid'])
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertNotIn('evidence_adopt',
                         [item['kind'] for item in resumed['data']['repairs']])
        self.assertEqual(self.read_state()['findings']['FIND-001']['stages']
                         ['static']['status'], 'PENDING')
        self.assertTrue(archive_dir.is_dir())


class VerdictTransactionTests(ResumeCliTestCase):
    def test_final_verdict_is_built_and_saved_while_workspace_lock_is_held(self):
        self.init_with_finding()
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        original_lock = run_store.workspace_lock
        original_save = cli_review._save_final_verdict
        depth = [0]
        observed = []

        @contextmanager
        def tracked_lock(root):
            with original_lock(root):
                depth[0] += 1
                try:
                    yield
                finally:
                    depth[0] -= 1

        def checked_save(*args, **kwargs):
            observed.append(depth[0])
            return original_save(*args, **kwargs)

        with mock.patch.object(run_store, 'workspace_lock', tracked_lock), \
                mock.patch.object(cli_review, '_save_final_verdict', checked_save):
            result = cli_review.resolve_verdict(
                'FIND-001', project=str(self.project),
                run_id=self.run_dir.name, environ=self.env)
        self.assertEqual(result['status'], 'FINAL')
        self.assertEqual(observed, [1])

    def test_concurrent_verdicts_serialize_and_both_updates_survive(self):
        self.init_with_findings(2)
        for finding_id in ('FIND-001', 'FIND-002'):
            self.archive_static(finding_id)
            self.archive_dynamic(finding_id)
        trace = self.root / 'verdict-trace.log'
        gate = self.root / 'verdict-gate'
        script = self.crash_script('hold-verdict-lock.py', [
            'import run_store, time',
            f'_trace = {str(trace)!r}',
            f'_gate = {str(gate)!r}',
            'def _log(message):',
            "    with open(_trace, 'a', encoding='utf-8') as handle:",
            "        handle.write(message + '\\n')",
            '_original_build = cli_review._build_final_document',
            '_original_lock = run_store.workspace_lock',
            'def _traced_lock(root):',
            "    _log('LOCK_ATTEMPT')",
            '    return _original_lock(root)',
            'run_store.workspace_lock = _traced_lock',
            'def _hold(*args, **kwargs):',
            '    if args[1] == "FIND-001":',
            "        _log('BUILDING')",
            '        while not os.path.exists(_gate):',
            '            time.sleep(0.05)',
            '    return _original_build(*args, **kwargs)',
            'cli_review._build_final_document = _hold',
        ])
        def spawn(finding_id, name):
            return subprocess.Popen(
                [sys.executable, str(script), 'verdict', finding_id,
                 '--run', self.run_dir.name], cwd=self.project, env=self.env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
        first = spawn('FIND-001', 'a')
        second = None
        try:
            import time
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if trace.exists() and 'BUILDING' in trace.read_text(encoding='utf-8'):
                    break
                if first.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertIn('BUILDING', trace.read_text(encoding='utf-8'))
            self.assertIsNone(first.poll())
            second = spawn('FIND-002', 'b')
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                lines = trace.read_text(encoding='utf-8').splitlines() if trace.exists() else []
                if lines.count('LOCK_ATTEMPT') >= 2:
                    break
                if second.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertEqual(
                (trace.read_text(encoding='utf-8').splitlines().count('LOCK_ATTEMPT')),
                2)
            self.assertIsNone(second.poll(), 'second verdict should wait on the workspace lock')
            gate.write_text('go', encoding='utf-8')
            first_out, first_err = first.communicate(timeout=10)
            second_out, second_err = second.communicate(timeout=10)
            self.assertEqual(first.returncode, 0, first_err)
            self.assertEqual(second.returncode, 0, second_err)
            self.assertEqual(json.loads(first_out)['data']['status'], 'FINAL')
            self.assertEqual(json.loads(second_out)['data']['status'], 'FINAL')
        finally:
            gate.write_text('go', encoding='utf-8')
            for process in (first, second):
                if process is None:
                    continue
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                for stream in (process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (AttributeError, OSError, ValueError):
                        pass
        saved = self.read_state()
        for finding_id in ('FIND-001', 'FIND-002'):
            self.assertEqual(
                saved['findings'][finding_id]['stages']['judge']['status'],
                'COMPLETED')
            self.assertTrue(
                (self.run_dir / 'findings' / finding_id / 'verdict.json').is_file())
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_failed_verdict_save_preserves_other_completed_finding(self):
        self.init_with_findings(2)
        self.archive_static('FIND-002')
        self.archive_dynamic('FIND-002')
        self.assertEqual(
            self.call('verdict', 'FIND-002')['data']['status'], 'FINAL')
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        before = self.read_state()
        original_save = cli_review.state.save

        def fail_save(path, value):
            if Path(path).name == 'state.json':
                raise OSError('injected verdict state save failure')
            return original_save(path, value)

        with mock.patch.object(cli_review.state, 'save', side_effect=fail_save):
            with self.assertRaises(OSError):
                cli_review.resolve_verdict(
                    'FIND-001', project=str(self.project),
                    run_id=self.run_dir.name, environ=self.env)
        after = self.read_state()
        self.assertEqual(
            after['findings']['FIND-002'], before['findings']['FIND-002'])
        self.assertEqual(
            after['findings']['FIND-001']['stages']['judge']['status'],
            before['findings']['FIND-001']['stages']['judge']['status'])
        self.assertTrue(
            (self.run_dir / 'findings' / 'FIND-002' / 'verdict.json').is_file())

    def test_post_write_failure_restores_state_and_removes_failed_verdict(self):
        self.init_with_findings(2)
        self.archive_static('FIND-002')
        self.archive_dynamic('FIND-002')
        self.assertEqual(
            self.call('verdict', 'FIND-002')['data']['status'], 'FINAL')
        self.archive_static('FIND-001')
        self.archive_dynamic('FIND-001')
        before = self.read_state()
        original_save = cli_review.state.save
        failed_once = [False]

        def fail_after_write(path, value):
            result = original_save(path, value)
            if (Path(path).name == 'state.json' and not failed_once[0]):
                failed_once[0] = True
                raise OSError('injected post-write verdict state failure')
            return result

        with mock.patch.object(
                cli_review.state, 'save', side_effect=fail_after_write):
            with self.assertRaises(OSError):
                cli_review.resolve_verdict(
                    'FIND-001', project=str(self.project),
                    run_id=self.run_dir.name, environ=self.env)
        self.assertTrue(failed_once[0])
        self.assertEqual(self.read_state(), before)
        self.assertFalse(
            (self.run_dir / 'findings' / 'FIND-001' / 'verdict.json').exists())
        self.assertTrue(
            (self.run_dir / 'findings' / 'FIND-002' / 'verdict.json').is_file())
        self.assertTrue(self.call('validate')['data']['valid'])

class LegacyVerdictWithoutHistoryTests(ResumeCliTestCase):
    def _legacy_verdict_fixture(self):
        legacy_root = self.root / 'legacy-cli'
        legacy_root.mkdir()
        archive = subprocess.Popen(
            ['git', '-C', str(Path(__file__).resolve().parents[1]),
             'archive', '2af9f7e', 'skills/report-to-crash-verify'],
            stdout=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=archive.stdout, mode='r|') as stream:
                stream.extractall(legacy_root)
        finally:
            archive.stdout.close()
        self.assertEqual(archive.wait(), 0)
        legacy_rtc = (legacy_root / 'skills' / 'report-to-crash-verify'
                      / 'scripts' / 'rtc.py')
        self.assertTrue(legacy_rtc.is_file())
        with mock.patch.object(cli_support, 'ENTRY', legacy_rtc):
            run_dir = self.init_with_finding()
            self.archive_static('FIND-001')
            self.archive_dynamic('FIND-001')
            verdict = self.call('verdict', 'FIND-001')
        self.assertEqual(verdict['data']['status'], 'FINAL')
        return run_dir

    def test_legacy_verdict_without_history_stays_valid_and_is_not_rewritten(self):
        run_dir = self._legacy_verdict_fixture()
        verdict_path = run_dir / 'findings' / 'FIND-001' / 'verdict.json'
        before = verdict_path.read_bytes()
        document = json.loads(before)
        self.assertNotIn('history_binding', document['extensions'])
        self.assertFalse((run_dir / 'history.json').exists())
        validated = self.call('validate')
        self.assertTrue(validated['data']['valid'], validated['errors'])
        resumed = self.call('resume')
        self.assertTrue(resumed['success'], resumed['errors'])
        self.assertEqual(verdict_path.read_bytes(), before)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_legacy_verdict_expires_after_relevant_history_is_imported(self):
        run_dir = self._legacy_verdict_fixture()
        verdict_path = run_dir / 'findings' / 'FIND-001' / 'verdict.json'
        before = verdict_path.read_bytes()
        record = {
            'schema_version': 1, 'id': 'hist-legacy-001',
            'source': 'curl-8.4.0', 'version': 'v1',
            'environment': 'ubuntu-22.04-gcc12',
            'configuration': {'sanitizer': 'asan'},
            'kind': 'CI_TEST', 'status': 'PASSED',
            'summary': 'legacy-compatible historical CI record',
            'refs': ['archived://ci/legacy-001'],
        }
        history_path = self.write_text('history-legacy.json', json.dumps(record))
        imported = self.call(
            'history', 'import', '--file', str(history_path),
            '--run', self.run_dir.name)
        self.assertTrue(imported['data']['changed'])
        bound = self.call(
            'history', 'bind', '--record-id', 'hist-legacy-001',
            '--finding-id', 'FIND-001', '--basis', 'STATIC-001',
            '--run', self.run_dir.name)
        self.assertTrue(bound['data']['changed'])
        self.assertTrue(bound['data']['comparable'])
        stale = self.call('validate', code=3)
        codes = [item.get('code') for item in stale['data']['errors']]
        self.assertIn('VERDICT_HISTORY_CHANGED', codes)
        self.assertEqual(verdict_path.read_bytes(), before)

"""Process-level tests for evidence archiving and final verdict resolution."""

import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from cli_support import SCRIPTS, call, call_script, invoke, reply_from
import cli_reports
import cli_review
import state
from intake import validate_document, validate_verdict
from observations import record_observation
from test_crash_stack import valid_case as crash_stack_valid_case
from test_crash_stack import valid_v2_case as crash_stack_v2_case


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class ReviewCliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.inputs = self.project / 'evidence-inputs'
        self.inputs.mkdir()
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.maxDiff = None
        self.workspace = self.project / '.report-to-crash-verify'
        self.run_dir = None

    # -- process, filesystem and fixture helpers -------------------------
    def call(self, *args, code=0, stdin=None):
        return call(self.project, *args, stdin=stdin, code=code, env=self.env)

    def call_script(self, script, *args, code=0):
        return call_script(self.project, script, *args, code=code,
                           env=self.env)

    def write_text(self, relative, text):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def write_bytes(self, relative, data):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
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
        name = name or f"{record.get('kind', 'record')}-{record['id']}.json"
        path = self.inputs / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(record, ensure_ascii=False, indent=1),
            encoding='utf-8')
        return path

    def evidence(self, record, *, code=0, name=None, finding_id='FIND-001',
                 extra=()):
        path = self.write_record(record, name)
        return self.call(
            'evidence', finding_id, '--file',
            str(path.relative_to(self.project)), *extra, code=code)

    def read_json(self, path):
        return json.loads(Path(path).read_text('utf-8'))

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
                snapshot[relative] = (
                    'file', sha256_hex(path.read_bytes()))
            else:
                snapshot[relative] = ('other',)
        return snapshot

    def init_with_finding(self):
        reply = self.call('init')
        self.run_dir = Path(reply['data']['run_dir'])
        doc = {'issues': [{'description': 'Synthetic review claim.'}]}
        mapping = [{
            'pointer': '/issues/0/description',
            'path': 'src/example.c',
            'start_line': 12,
            'type': 'CWE-787',
            'cwe': ['CWE-787'],
            'severity': 'HIGH',
            'rule_id': 'R-1',
            'version': 'v1',
            'function': 'parse',
        }]
        self.write_text('report.json',
                        json.dumps(doc, ensure_ascii=False))
        imported = self.call(
            'import', '--format', 'json', '--file', 'report.json',
            '--mapping', json.dumps(mapping, ensure_ascii=False))
        self.assertEqual(imported['data']['total'], 1)
        self.assertEqual(imported['data']['finding_ids'], ['FIND-001'])
        self.write_input('static/notes.txt', 'synthetic static evidence\n')
        self.write_input('logs/run.txt', 'synthetic dynamic log\n')
        self.write_input('review/notes.txt', 'synthetic review notes\n')
        return self.run_dir

    # -- schema-shaped synthetic records ---------------------------------
    @staticmethod
    def static_record(*, record_id='STATIC-001', verdict='CONFIRMED',
                      confidence='HIGH', refs=('static/notes.txt',),
                      version='v1', finding_id='FIND-001', extensions=None):
        refs = list(refs)
        record = {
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
                    'id': 'SE-1',
                    'kind': 'FACT',
                    'statement': 'Synthetic supporting fact.',
                    'refs': refs,
                    'limitations': [],
                }],
                'counter': [],
                'unknown': [],
            },
        }
        if extensions is not None:
            record['extensions'] = extensions
        return record

    @staticmethod
    def dynamic_record(observation, *, record_id='DYNAMIC-001',
                       refs=('logs/run.txt',), coverage='full',
                       version='v1', finding_id='FIND-001', extensions=None):
        refs = list(refs)
        dynamic = dict(observation)
        dynamic['coverage'] = {'level': coverage, 'refs': refs}
        dynamic['log_refs'] = refs
        dynamic['duration_ms'] = 25
        dynamic['stop_reason'] = 'completed'
        record = {
            'kind': 'dynamic',
            'id': record_id,
            'finding_id': finding_id,
            'version': version,
            'provenance': {'kind': 'DYNAMIC_TEST',
                           'source': 'synthetic test fixture'},
            'refs': refs,
            'dynamic': dynamic,
        }
        if extensions is not None:
            record['extensions'] = extensions
        return record

    @staticmethod
    def review_record(*, record_id='REVIEW-001', gaps=(), version='v1',
                      finding_id='FIND-001', refs=('review/notes.txt',),
                      context_isolation='HOST_CONFIRMED'):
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
                'context_isolation': context_isolation,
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
                'branch': branch,
                'status': status,
                'reason': reason,
                'gaps': list(gaps),
            },
        }

    def archive_static(self, record=None, **kwargs):
        record = record or self.static_record(**kwargs)
        return self.evidence(record)

    def archive_dynamic(self, observation, record=None, **kwargs):
        record = record or self.dynamic_record(observation, **kwargs)
        return self.evidence(record)

    def archive_pair(self, *, static=None, dynamic=None):
        static = static or self.static_record()
        if dynamic is None:
            dynamic = self.dynamic_record(
                record_observation('COMPLETED', 1, 'COMPLETED', True, True))
        self.archive_static(static)
        self.archive_dynamic(None, record=dynamic)

    def failure_script(self, target='state.json', *, after=False,
                       message='injected write failure'):
        body = [
            'import sys',
            f'sys.path.insert(0, {str(SCRIPTS)!r})',
            'import rtc',
            'import state',
            '_real_save = state.save',
            'def _failing_save(path, value):',
            '    if str(path).replace("\\\\", "/").endswith('
            f'{("/" + target)!r}):',
        ]
        if after:
            body += [
                '        _real_save(path, value)',
                f'        raise OSError({message!r})',
                '    return _real_save(path, value)',
            ]
        else:
            body += [
                f'        raise OSError({message!r})',
                '    return _real_save(path, value)',
            ]
        body += [
            'state.save = _failing_save',
            'raise SystemExit(rtc.main(sys.argv[1:]))',
        ]
        script = self.root / ('flaky-after.py' if after else 'flaky.py')
        script.write_text('\n'.join(body) + '\n', encoding='utf-8')
        return script

    def death_script(self, *, after=False):
        body = [
            'import os',
            'import sys',
            f'sys.path.insert(0, {str(SCRIPTS)!r})',
            'import rtc',
            'import state',
            '_real_save = state.save',
            'def _dying_save(path, value):',
            '    if str(path).replace("\\\\", "/").endswith("/state.json"):',
        ]
        if after:
            body += [
                '        _real_save(path, value)',
                '        os._exit(9)',
            ]
        else:
            body += [
                '        os._exit(9)',
            ]
        body += [
            '    return _real_save(path, value)',
            'state.save = _dying_save',
            'raise SystemExit(rtc.main(sys.argv[1:]))',
        ]
        script = self.root / ('dying-after.py' if after else 'dying.py')
        script.write_text('\n'.join(body) + '\n', encoding='utf-8')
        return script

    def rewrite_archive_record(self, run_dir, record_id, record):
        archive = run_dir / 'evidence' / record_id
        record_bytes = state._serialize(record)
        (archive / 'record.json').write_bytes(record_bytes)
        manifest = self.read_json(archive / 'manifest.json')
        manifest['record_sha256'] = sha256_hex(record_bytes)
        manifest['record_size'] = len(record_bytes)
        manifest_bytes = state._serialize(manifest)
        (archive / 'manifest.json').write_bytes(manifest_bytes)
        return record_bytes, manifest_bytes

    def set_finding_version(self, run_dir, version):
        path = run_dir / 'findings/FIND-001/finding.json'
        finding = self.read_json(path)
        finding['version'] = version
        path.write_text(
            json.dumps(finding, ensure_ascii=False, sort_keys=True, indent=2)
            + '\n', encoding='utf-8')

    def bind_fingerprint(self, run_dir):
        path = run_dir / 'state.json'
        doc = self.read_json(path)
        digest = 'sha256:' + 'a' * 64
        doc['fingerprint'] = state.fingerprint(
            input_report_digest=digest, source_revision='source-v1',
            working_tree_digest=digest, build_config_digest=digest,
            environment_digest=digest, skill_version='v0.2-test',
            config_version='v0.2-test')
        state.save(path, doc)
        return doc['fingerprint']


class EvidenceArchiveTests(ReviewCliTestCase):
    def test_static_archive_is_canonical_content_addressed_and_updates_state(self):
        run_dir = self.init_with_finding()
        record = self.static_record()
        out = self.archive_static(record)
        data = out['data']
        self.assertEqual(data['id'], 'STATIC-001')
        self.assertEqual(data['kind'], 'static')
        self.assertEqual(data['version'], 'v1')
        self.assertEqual(data['stage'], 'static')
        self.assertEqual(data['stage_status'], 'COMPLETED')
        self.assertEqual(data['evidence_version'], 1)
        self.assertTrue(data['changed'])
        self.assertFalse(data['idempotent'])

        archive = run_dir / 'evidence' / 'STATIC-001'
        record_bytes = (archive / 'record.json').read_bytes()
        manifest_bytes = (archive / 'manifest.json').read_bytes()
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest['version'], 1)
        self.assertEqual(manifest['record_id'], 'STATIC-001')
        self.assertEqual(manifest['finding_id'], 'FIND-001')
        self.assertEqual(manifest['kind'], 'static')
        self.assertEqual(manifest['record_version'], 'v1')
        self.assertEqual(manifest['record_ref'],
                         'evidence/STATIC-001/record.json')
        self.assertEqual(manifest['record_sha256'], sha256_hex(record_bytes))
        self.assertEqual(manifest['record_size'], len(record_bytes))
        self.assertEqual(data['record_sha256'], manifest['record_sha256'])
        self.assertEqual(data['manifest_sha256'], sha256_hex(manifest_bytes))
        self.assertEqual(len(manifest['refs']), 1)
        item = manifest['refs'][0]
        self.assertEqual(item['ref'], 'static/notes.txt')
        self.assertEqual(item['sha256'],
                         sha256_hex((self.inputs / 'static/notes.txt').read_bytes()))
        self.assertEqual(item['size'],
                         (self.inputs / 'static/notes.txt').stat().st_size)
        self.assertEqual(item['blob_ref'],
                         f"evidence/STATIC-001/blobs/{item['sha256']}")
        blob = run_dir / item['blob_ref']
        self.assertEqual(blob.read_bytes(),
                         (self.inputs / 'static/notes.txt').read_bytes())

        saved = self.read_json(run_dir / 'state.json')
        stage = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(stage['status'], 'COMPLETED')
        self.assertEqual(stage['evidence_version'], 1)
        self.assertEqual(stage['evidence']['version'], 1)
        self.assertEqual(stage['evidence']['record_id'], 'STATIC-001')
        self.assertEqual(stage['evidence']['record_kind'], 'static')
        self.assertEqual(stage['evidence']['record_sha256'],
                         manifest['record_sha256'])
        self.assertEqual(stage['evidence']['refs'], [
            'evidence/STATIC-001/record.json',
            'evidence/STATIC-001/manifest.json',
        ])
        self.assertEqual(stage['evidence']['fingerprint'],
                         stage['fingerprint'])
        self.assertEqual(saved['findings']['FIND-001']['stages']['judge']['status'],
                         'PENDING')

    def test_own_stale_staging_directory_is_cleaned_but_links_are_left(self):
        run_dir = self.init_with_finding()
        stale = run_dir / '.evidence-stale'
        stale.mkdir()
        (stale / 'partial').write_text('partial staging\n', encoding='utf-8')
        (stale / cli_review.EVIDENCE_STAGING_OWNER_FILENAME).write_text(
            json.dumps({
                'version': cli_review.EVIDENCE_STAGING_OWNER_VERSION,
                'purpose': cli_review.EVIDENCE_STAGING_PURPOSE}),
            encoding='utf-8')
        outside = self.root / 'outside-staging-target'
        outside.mkdir()
        link = run_dir / '.evidence-link'
        link.symlink_to(outside)
        self.archive_static()
        self.assertFalse(stale.exists())
        self.assertTrue(link.is_symlink())
        self.assertTrue(outside.is_dir())

    def test_foreign_allowed_layout_evidence_staging_without_owner_is_preserved(self):
        run_dir = self.init_with_finding()
        foreign = run_dir / '.evidence-foreign'
        foreign.mkdir()
        (foreign / 'record.json').write_text('{}\n', encoding='utf-8')
        (foreign / 'manifest.json').write_text('{}\n', encoding='utf-8')
        (foreign / 'blobs').mkdir()
        self.archive_static()
        self.assertTrue(foreign.is_dir())
        self.assertTrue((foreign / 'record.json').is_file())

    def test_static_schema_record_without_optional_kind_is_inferred(self):
        run_dir = self.init_with_finding()
        record = self.static_record()
        del record['kind']
        out = self.evidence(record)
        self.assertEqual(out['data']['kind'], 'static')
        self.assertEqual(out['data']['stage_status'], 'COMPLETED')
        loaded = (run_dir / 'evidence/STATIC-001/record.json')
        self.assertEqual(self.read_json(loaded)['static']['verdict'],
                         'CONFIRMED')

    def test_public_archive_loaders_revalidate_and_expose_copies(self):
        from cli_review import list_archived_records, load_archived_record

        run_dir = self.init_with_finding()
        self.archive_static()
        self.archive_dynamic(None, record=self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True)))
        loaded = load_archived_record(run_dir, 'STATIC-001')
        self.assertEqual(loaded['record']['id'], 'STATIC-001')
        self.assertEqual(loaded['manifest']['record_id'], 'STATIC-001')
        self.assertEqual(
            [item['id'] for item in list_archived_records(run_dir, 'FIND-001')],
            ['DYNAMIC-001', 'STATIC-001'])
        loaded['record']['id'] = 'MUTATED'
        again = load_archived_record(run_dir, 'STATIC-001')
        self.assertEqual(again['record']['id'], 'STATIC-001')

        manifest = loaded['manifest']
        blob = run_dir / manifest['refs'][0]['blob_ref']
        blob.write_bytes(b'tampered\n')
        with self.assertRaises(ValueError):
            load_archived_record(run_dir, 'STATIC-001')
        self.assertEqual(
            [item['id'] for item in list_archived_records(run_dir, 'FIND-001')],
            ['DYNAMIC-001'])

    def test_identical_resubmission_is_a_byte_for_byte_noop(self):
        run_dir = self.init_with_finding()
        record = self.static_record()
        first = self.archive_static(record)
        before = self.tree_hashes(self.workspace)
        second = self.archive_static(record)
        self.assertTrue(second['data']['idempotent'])
        self.assertFalse(second['data']['changed'])
        self.assertEqual(second['data']['evidence_version'], 1)
        self.assertEqual(second['data']['manifest_sha256'],
                         first['data']['manifest_sha256'])
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_changed_same_record_id_is_a_state_conflict(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        before = self.tree_hashes(self.workspace)
        changed = self.static_record(verdict='LIKELY_TRUE')
        out = self.evidence(changed, code=3)
        self.assertEqual(out['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_changed_artifact_for_same_record_id_is_a_state_conflict(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        before = self.tree_hashes(self.workspace)
        self.write_input('static/notes.txt', 'different contents\n')
        out = self.evidence(self.static_record(), code=3)
        self.assertEqual(out['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_explicit_base_dir_resolves_references_outside_record_directory(self):
        run_dir = self.init_with_finding()
        records = self.project / 'records'
        records.mkdir()
        record = self.static_record()
        record_path = records / 'static.json'
        record_path.write_text(json.dumps(record), encoding='utf-8')
        out = self.call(
            'evidence', 'FIND-001', '--file', 'records/static.json',
            '--base-dir', 'evidence-inputs')
        self.assertEqual(out['data']['kind'], 'static')
        self.assertTrue((run_dir / 'evidence/STATIC-001/record.json').is_file())

    def test_missing_empty_wrong_id_version_schema_and_coverage_are_rejected(self):
        self.init_with_finding()
        before = self.tree_hashes(self.workspace)

        missing_file = self.static_record()
        missing_file['refs'] = ['static/missing.txt']
        missing_file['static']['supporting'][0]['refs'] = ['static/missing.txt']

        empty_refs = self.static_record()
        empty_refs['refs'] = []
        empty_refs['static']['supporting'][0]['refs'] = []

        wrong_id = self.static_record(finding_id='FIND-002')
        wrong_version = self.static_record(version='v2')
        invalid_schema = self.static_record()
        del invalid_schema['static']['counter']

        conflict = record_observation(
            'COMPLETED', 0, 'COMPLETED', False, True)
        bad_coverage = self.dynamic_record(conflict, coverage='full')
        bad_verdict = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True))
        bad_verdict['dynamic']['dynamic_verdict'] = 'NOT_REPRODUCED'
        bad_conflict = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True))
        bad_conflict['dynamic']['evidence_conflict'] = True

        bad_records = (
            ('missing-file', missing_file),
            ('empty-refs', empty_refs),
            ('wrong-id', wrong_id),
            ('wrong-version', wrong_version),
            ('invalid-schema', invalid_schema),
            ('bad-coverage', bad_coverage),
            ('bad-verdict', bad_verdict),
            ('bad-conflict', bad_conflict),
        )
        for label, record in bad_records:
            with self.subTest(label=label):
                out = self.evidence(record, name=f'{label}.json', code=2)
                self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_dynamic_log_refs_and_coverage_contract_is_enforced(self):
        self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        self.write_input('logs/empty.log', b'')
        reproduced = record_observation(
            'COMPLETED', 1, 'COMPLETED', True, True)
        unrelated = record_observation(
            'COMPLETED', 0, 'COMPLETED', True, False)
        unknown = record_observation(
            'COMPLETED', 0, 'COMPLETED', None, False)

        omitted_logs = self.dynamic_record(reproduced)
        del omitted_logs['dynamic']['log_refs']
        empty_logs = self.dynamic_record(reproduced)
        empty_logs['dynamic']['log_refs'] = []
        blank_log_ref = self.dynamic_record(reproduced)
        blank_log_ref['dynamic']['log_refs'] = ['']
        missing_log_file = self.dynamic_record(reproduced)
        missing_log_file['dynamic']['log_refs'] = ['logs/missing.log']
        zero_log_file = self.dynamic_record(reproduced)
        zero_log_file['dynamic']['log_refs'] = ['logs/empty.log']
        omitted_coverage = self.dynamic_record(unrelated)
        del omitted_coverage['dynamic']['coverage']
        coverage_without_refs = self.dynamic_record(reproduced)
        coverage_without_refs['dynamic']['coverage'] = {'level': 'full'}
        coverage_empty_refs = self.dynamic_record(reproduced)
        coverage_empty_refs['dynamic']['coverage'] = {
            'level': 'full', 'refs': []}
        coverage_blank_ref = self.dynamic_record(reproduced)
        coverage_blank_ref['dynamic']['coverage'] = {
            'level': 'full', 'refs': ['']}
        missing_coverage_file = self.dynamic_record(reproduced)
        missing_coverage_file['dynamic']['coverage'] = {
            'level': 'full', 'refs': ['logs/missing-coverage.txt']}
        zero_coverage_file = self.dynamic_record(reproduced)
        zero_coverage_file['dynamic']['coverage'] = {
            'level': 'full', 'refs': ['logs/empty.log']}
        nested_without_coverage = self.dynamic_record(reproduced)
        nested_without_coverage['dynamic']['observations'] = [unrelated]
        nested_zero_coverage = self.dynamic_record(unknown, coverage='unknown')
        nested = dict(record_observation(
            'COMPLETED', 0, 'COMPLETED', None, False))
        nested['coverage'] = {'level': 'partial', 'refs': ['logs/empty.log']}
        nested_zero_coverage['dynamic']['observations'] = [nested]
        nested_zero_log = self.dynamic_record(unknown, coverage='unknown')
        nested_log = dict(record_observation(
            'COMPLETED', 0, 'COMPLETED', None, False))
        nested_log['log_refs'] = ['logs/empty.log']
        nested_zero_log['dynamic']['observations'] = [nested_log]
        zero_static = self.static_record(
            record_id='STATIC-EMPTY', refs=('logs/empty.log',))
        zero_limitation = self.limitation_record(
            record_id='LIMIT-EMPTY', refs=('logs/empty.log',))
        zero_review = self.review_record(
            record_id='REVIEW-EMPTY', refs=('logs/empty.log',))

        bad_records = (
            ('omitted-log-refs', omitted_logs),
            ('empty-log-refs', empty_logs),
            ('blank-log-ref', blank_log_ref),
            ('missing-log-file', missing_log_file),
            ('zero-log-file', zero_log_file),
            ('omitted-coverage-with-coverage-claim', omitted_coverage),
            ('coverage-without-refs', coverage_without_refs),
            ('coverage-empty-refs', coverage_empty_refs),
            ('coverage-blank-ref', coverage_blank_ref),
            ('missing-coverage-file', missing_coverage_file),
            ('zero-coverage-file', zero_coverage_file),
            ('nested-without-coverage', nested_without_coverage),
            ('nested-zero-coverage', nested_zero_coverage),
            ('nested-zero-log-file', nested_zero_log),
            ('zero-static-artifact', zero_static),
            ('zero-limitation-artifact', zero_limitation),
            ('zero-review-artifact', zero_review),
        )
        for label, record in bad_records:
            with self.subTest(label=label):
                out = self.evidence(record, name=f'{label}.json', code=2)
                self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertEqual(self.tree_hashes(self.workspace), before)

        # Unknown coverage (covered=null) may omit the coverage object, but the
        # actual log refs remain mandatory and are still archived.
        unknown_without_coverage = self.dynamic_record(
            record_observation('COMPLETED', 0, 'COMPLETED', None, False))
        unknown_without_coverage['dynamic'].pop('coverage')
        out = self.evidence(
            unknown_without_coverage, name='unknown-without-coverage.json')
        self.assertEqual(out['data']['kind'], 'dynamic')
        self.assertEqual(out['data']['stage_status'], 'COMPLETED')
        manifest = self.read_json(
            self.run_dir / 'evidence/DYNAMIC-001/manifest.json')
        self.assertEqual([item['ref'] for item in manifest['refs']],
                         ['logs/run.txt'])

    def test_dynamic_log_and_coverage_refs_are_all_copied_into_blobs(self):
        run_dir = self.init_with_finding()
        self.write_input('logs/coverage.txt', 'synthetic coverage report\n')
        self.write_input('logs/nested.log', 'synthetic nested log\n')
        self.write_input('logs/nested-coverage.txt',
                         'synthetic nested coverage\n')
        observation = record_observation(
            'COMPLETED', 0, 'COMPLETED', True, False)
        record = self.dynamic_record(observation, refs=('logs/run.txt',))
        record['dynamic']['coverage']['refs'] = ['logs/coverage.txt']
        nested = dict(record_observation(
            'COMPLETED', 0, 'COMPLETED', None, False))
        nested['coverage'] = {
            'level': 'partial', 'refs': ['logs/nested-coverage.txt']}
        nested['log_refs'] = ['logs/nested.log']
        record['dynamic']['observations'] = [nested]

        out = self.evidence(record, name='dynamic-distinct-refs.json')
        self.assertEqual(out['data']['kind'], 'dynamic')
        expected = {
            'logs/run.txt': (self.inputs / 'logs/run.txt').read_bytes(),
            'logs/coverage.txt': b'synthetic coverage report\n',
            'logs/nested.log': b'synthetic nested log\n',
            'logs/nested-coverage.txt': b'synthetic nested coverage\n',
        }
        manifest = self.read_json(run_dir / 'evidence/DYNAMIC-001/manifest.json')
        self.assertEqual([item['ref'] for item in manifest['refs']],
                         sorted(expected))
        for item in manifest['refs']:
            data = expected[item['ref']]
            self.assertEqual(item['size'], len(data))
            self.assertEqual(item['sha256'], sha256_hex(data))
            self.assertEqual(
                item['blob_ref'], f"evidence/DYNAMIC-001/blobs/{item['sha256']}")
            self.assertEqual((run_dir / item['blob_ref']).read_bytes(), data)
            self.assertGreater(item['size'], 0)
        self.assertEqual(
            {item['ref'] for item in out['data']['artifacts']}, set(expected))
        loaded = cli_review.load_archived_record(run_dir, 'DYNAMIC-001')
        self.assertEqual([item['ref'] for item in loaded['manifest']['refs']],
                         sorted(expected))

    def test_archived_zero_byte_artifacts_and_manifests_are_invalid(self):
        run_dir = self.init_with_finding()
        self.archive_static()
        archive = run_dir / 'evidence/STATIC-001'
        manifest = self.read_json(archive / 'manifest.json')
        entry = manifest['refs'][0]
        (run_dir / entry['blob_ref']).unlink()
        empty_digest = sha256_hex(b'')
        (archive / 'blobs' / empty_digest).write_bytes(b'')
        entry.update({
            'sha256': empty_digest,
            'size': 0,
            'blob_ref': f'evidence/STATIC-001/blobs/{empty_digest}',
        })
        (archive / 'manifest.json').write_bytes(state._serialize(manifest))

        inspected = cli_review._inspect_archive(run_dir, 'STATIC-001')
        self.assertFalse(inspected['valid'])
        self.assertIsNotNone(inspected['record'])
        with self.assertRaises(ValueError):
            cli_review.load_archived_record(run_dir, 'STATIC-001')
        self.assertEqual(cli_review.list_archived_records(run_dir), [])

        self.archive_dynamic(record_observation(
            'COMPLETED', 1, 'COMPLETED', True, True))
        pending = self.call('verdict', 'FIND-001')
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      pending['data']['review_reasons'])
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())
        validated = self.call('validate', code=3)
        self.assertFalse(validated['data']['valid'])
        self.assertIn('EVIDENCE_ARCHIVE_INVALID',
                      {error['code'] for error in validated['data']['errors']})

        (run_dir / 'evidence/DYNAMIC-001/manifest.json').write_bytes(b'')
        self.assertFalse(
            cli_review._inspect_archive(run_dir, 'DYNAMIC-001')['valid'])

    def test_traversal_absolute_url_backslash_and_symlink_refs_are_rejected(self):
        self.init_with_finding()
        outside = self.root / 'outside-secret.txt'
        outside.write_text('outside secret\n', encoding='utf-8')
        link = self.inputs / 'linked-notes.txt'
        link.symlink_to(outside)
        before = self.tree_hashes(self.workspace)
        refs = (
            '../outside-secret.txt',
            str(outside),
            'https://example.invalid/evidence.txt',
            'static\\notes.txt',
            'linked-notes.txt',
        )
        for index, ref in enumerate(refs):
            with self.subTest(ref=ref):
                record = self.static_record(
                    record_id=f'STATIC-BAD-{index}', refs=(ref,))
                out = self.evidence(
                    record, name=f'unsafe-{index}.json', code=2)
                self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_oversized_and_non_regular_inputs_are_rejected(self):
        self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        self.write_input('static/huge.txt', b'x' * (1024 * 1024 + 1))
        over = self.static_record(
            record_id='STATIC-OVERSIZE', refs=('static/huge.txt',))
        out = self.evidence(over, name='oversized-artifact.json', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

        (self.inputs / 'static' / 'directory.txt').mkdir()
        directory_ref = self.static_record(
            record_id='STATIC-DIRECTORY', refs=('static/directory.txt',))
        out = self.evidence(
            directory_ref, name='nonregular-artifact.json', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

        huge_record = self.inputs / 'huge-record.json'
        huge_record.write_bytes(b'{' + b' ' * (1024 * 1024 + 1) + b'}')
        out = self.call(
            'evidence', 'FIND-001', '--file',
            str(huge_record.relative_to(self.project)), code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

        directory_record = self.inputs / 'record-directory'
        directory_record.mkdir()
        out = self.call(
            'evidence', 'FIND-001', '--file',
            str(directory_record.relative_to(self.project)), code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_independent_review_is_archived_without_claiming_a_branch(self):
        run_dir = self.init_with_finding()
        record = self.review_record(gaps=['Synthetic review gap.'])
        out = self.evidence(record)
        data = out['data']
        self.assertEqual(data['kind'], 'independent_review')
        self.assertEqual(data['review_count'], 1)
        self.assertIsNone(data['stage'])
        archive = run_dir / 'evidence' / 'REVIEW-001'
        self.assertTrue((archive / 'record.json').is_file())
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(saved['findings']['FIND-001']['stages']['static']['status'],
                         'PENDING')
        self.assertEqual(saved['findings']['FIND-001']['stages']['dynamic']['status'],
                         'PENDING')
        before = self.tree_hashes(self.workspace)
        again = self.evidence(record)
        self.assertTrue(again['data']['idempotent'])
        self.assertEqual(self.tree_hashes(self.workspace), before)
        other = self.review_record(record_id='REVIEW-002')
        second = self.evidence(other, code=3)
        self.assertEqual(second['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)


class VerdictResolutionTests(ReviewCliTestCase):
    def test_static_and_dynamic_confirmation_has_both_basis(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        out = self.call('verdict', 'FIND-001')
        data = out['data']
        self.assertEqual(data['status'], 'FINAL')
        self.assertEqual(data['verdict'], 'CONFIRMED')
        self.assertEqual(data['basis'], 'BOTH')
        self.assertFalse(data['review_required'])
        self.assertEqual(data['review_reasons'], [])
        self.assertFalse(data['evidence_conflict'])
        self.assertEqual(data['reviews'], 0)
        self.assertEqual(data['verdict_ref'],
                         'findings/FIND-001/verdict.json')
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['verdict'], 'CONFIRMED')
        self.assertEqual(doc['basis'], 'BOTH')
        self.assertEqual(doc['static_verdict'], 'CONFIRMED')
        self.assertEqual(doc['dynamic_verdict'], 'REPRODUCED')
        self.assertEqual(doc['version'], 'v1')
        self.assertFalse(doc['review_required'])
        self.assertEqual(doc['evidence_conflict'], False)
        self.assertTrue(doc['refs'])
        saved = self.read_json(run_dir / 'state.json')
        judge = saved['findings']['FIND-001']['stages']['judge']
        self.assertEqual(judge['status'], 'COMPLETED')
        self.assertEqual(judge['evidence']['refs'],
                         ['findings/FIND-001/verdict.json'])
        self.assertEqual(judge['evidence']['verdict_sha256'],
                         sha256_hex(
                             (run_dir / 'findings/FIND-001/verdict.json').read_bytes()))
        self.assertEqual(saved['findings']['FIND-001']['stages']['report']['status'],
                         'PENDING')

    def test_static_only_confirmation(self):
        run_dir = self.init_with_finding()
        self.archive_pair(
            static=self.static_record(),
            dynamic=self.dynamic_record(record_observation(
                'COMPLETED', 0, 'COMPLETED', True, False)))
        out = self.call('verdict', 'FIND-001')
        self.assertEqual(out['data']['verdict'], 'CONFIRMED')
        self.assertEqual(out['data']['basis'], 'STATIC_ONLY')
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['static_verdict'], 'CONFIRMED')
        self.assertEqual(doc['dynamic_verdict'], 'NOT_REPRODUCED')

    def test_dynamic_only_confirmation_uses_static_likely_true(self):
        run_dir = self.init_with_finding()
        self.archive_pair(
            static=self.static_record(verdict='LIKELY_TRUE',
                                      confidence='MEDIUM'),
            dynamic=self.dynamic_record(record_observation(
                'COMPLETED', 1, 'COMPLETED', True, True)))
        out = self.call('verdict', 'FIND-001')
        self.assertEqual(out['data']['verdict'], 'CONFIRMED')
        self.assertEqual(out['data']['basis'], 'DYNAMIC_ONLY')
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['static_verdict'], 'LIKELY_TRUE')
        self.assertEqual(doc['dynamic_verdict'], 'REPRODUCED')

    def test_conflict_waits_for_one_independent_review_then_is_inconclusive(self):
        run_dir = self.init_with_finding()
        conflict = record_observation(
            'COMPLETED', 0, 'COMPLETED', False, True)
        self.archive_pair(
            static=self.static_record(),
            dynamic=self.dynamic_record(conflict, coverage='uncovered'))
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        pending = self.call('verdict', 'FIND-001')
        self.assertTrue(pending['success'])
        pending_data = pending['data']
        self.assertEqual(pending_data['status'], 'REVIEW_REQUIRED')
        self.assertEqual(pending_data['verdict'], 'REVIEW')
        self.assertEqual(pending_data['basis'], 'NONE')
        self.assertTrue(pending_data['review_required'])
        self.assertIn('EVIDENCE_CONFLICT', pending_data['review_reasons'])
        self.assertEqual(pending_data['reviews'], 0)
        self.assertFalse(verdict_path.exists())
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['status'],
            'PENDING')

        gap = 'The independent reviewer could not establish target coverage.'
        review = self.review_record(gaps=[gap])
        archived = self.evidence(review)
        self.assertEqual(archived['data']['review_count'], 1)
        final = self.call('verdict', 'FIND-001')
        data = final['data']
        self.assertEqual(data['status'], 'FINAL')
        self.assertEqual(data['verdict'], 'INCONCLUSIVE')
        self.assertEqual(data['basis'], 'NONE')
        self.assertFalse(data['review_required'])
        self.assertEqual(data['reviews'], 1)
        self.assertIn('EVIDENCE_CONFLICT', data['review_reasons'])
        self.assertIn(gap, data['missing_info'])
        doc = self.read_json(verdict_path)
        validate_verdict(doc)
        self.assertEqual(doc['verdict'], 'INCONCLUSIVE')
        self.assertEqual(doc['basis'], 'NONE')
        self.assertIn('EVIDENCE_CONFLICT', doc['review_reasons'])
        self.assertIn(gap, doc['missing_info'])
        self.assertTrue(doc['evidence_conflict'])
        self.assertEqual(doc['static_verdict'], 'CONFIRMED')
        self.assertEqual(doc['dynamic_verdict'], 'INCONCLUSIVE')
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['status'],
            'COMPLETED')
        self.assertIn('review_record_ids',
                      saved['findings']['FIND-001']['stages']['judge']['evidence'])
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['evidence'][
                'review_record_ids'], ['REVIEW-001'])

    def test_version_mismatch_is_a_review_trigger_and_old_verdict_is_not_reused(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        finding_path = run_dir / 'findings/FIND-001/finding.json'
        finding = self.read_json(finding_path)
        finding['version'] = 'v2'
        finding_path.write_text(
            json.dumps(finding, ensure_ascii=False, sort_keys=True, indent=2)
            + '\n', encoding='utf-8')
        pending = self.call('verdict', 'FIND-001')
        self.assertTrue(pending['success'])
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('VERSION_MISMATCH', pending['data']['review_reasons'])
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())
        gap = 'The archived branches were recorded for another version.'
        self.evidence(self.review_record(gaps=[gap], version='v2'))
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['basis'], 'NONE')
        self.assertIn('VERSION_MISMATCH', final['data']['review_reasons'])
        self.assertIn(gap, final['data']['missing_info'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['version'], 'v2')

    def test_explicit_missing_counter_evidence_review_causes_review(self):
        run_dir = self.init_with_finding()
        record = self.static_record(extensions={
            'review_reasons': ['MISSING_COUNTER_EVIDENCE_REVIEW']})
        self.archive_pair(
            static=record,
            dynamic=self.dynamic_record(record_observation(
                'COMPLETED', 1, 'COMPLETED', True, True)))
        pending = self.call('verdict', 'FIND-001')
        self.assertTrue(pending['success'])
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertEqual(
            pending['data']['review_reasons'],
            ['MISSING_COUNTER_EVIDENCE_REVIEW'])
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())

    def test_archived_reference_integrity_failure_is_a_review_trigger(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        manifest = self.read_json(
            run_dir / 'evidence/STATIC-001/manifest.json')
        (run_dir / manifest['refs'][0]['blob_ref']).unlink()
        pending = self.call('verdict', 'FIND-001')
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      pending['data']['review_reasons'])
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())
        gap = 'A stored evidence artifact failed its digest check.'
        self.evidence(self.review_record(gaps=[gap]))
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      final['data']['review_reasons'])
        self.assertIn(gap, final['data']['missing_info'])
        validate_verdict(
            self.read_json(run_dir / 'findings/FIND-001/verdict.json'))

    def test_static_limitation_gives_honest_inconclusive_with_missing_info(self):
        run_dir = self.init_with_finding()
        self.archive_dynamic(None, record=self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True)))
        no_static = self.call('verdict', 'FIND-001')
        self.assertTrue(no_static['success'])
        self.assertEqual(no_static['data']['status'], 'PENDING')
        self.assertFalse(
            (run_dir / 'findings/FIND-001/verdict.json').exists())
        reason = 'The authorized static source snapshot was unavailable.'
        gap = 'No source snapshot was supplied for static review.'
        self.evidence(self.limitation_record(gaps=[gap], reason=reason))
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['basis'], 'NONE')
        self.assertIn(gap, final['data']['missing_info'])
        self.assertIn(reason, final['data']['missing_info'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertIsNone(doc['static_verdict'])
        self.assertEqual(doc['static_status'], 'SKIPPED')
        self.assertEqual(doc['static_limitation'], reason)
        self.assertEqual(doc['dynamic_verdict'], 'REPRODUCED')
        self.assertEqual(doc['dynamic_status'], 'COMPLETED')
        self.assertEqual(doc['verdict'], 'INCONCLUSIVE')
        self.assertEqual(doc['basis'], 'NONE')
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'SKIPPED')
        self.assertEqual(static['evidence']['record_kind'], 'limitation')

    def test_repeated_verdict_is_idempotent_and_new_evidence_invalidates_it(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        first = self.call('verdict', 'FIND-001')
        before = self.tree_hashes(self.workspace)
        second = self.call('verdict', 'FIND-001')
        self.assertTrue(second['data']['idempotent'])
        self.assertFalse(second['data']['changed'])
        self.assertEqual(second['data']['verdict_sha256'],
                         first['data']['verdict_sha256'])
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertTrue(self.archive_static(self.static_record())['data'][
            'idempotent'])
        self.assertEqual(self.tree_hashes(self.workspace), before)

        replacement = self.static_record(record_id='STATIC-002')
        changed = self.archive_static(replacement)
        self.assertTrue(changed['data']['changed'])
        self.assertEqual(changed['data']['evidence_version'], 2)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['status'], 'COMPLETED')
        self.assertEqual(stages['static']['evidence']['record_id'], 'STATIC-002')
        self.assertEqual(stages['static']['evidence_version'], 2)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertIsNone(stages['judge']['evidence'])
        self.assertEqual(len(stages['static']['history']), 1)
        again = self.call('verdict', 'FIND-001')
        self.assertTrue(again['data']['changed'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertIn('evidence/STATIC-002/record.json', doc['refs'])
        self.assertNotIn('evidence/STATIC-001/record.json', doc['refs'])

    def test_no_raw_input_or_exception_text_leaks(self):
        self.init_with_finding()
        secret = 'SECRET-RAW-9f673e'
        record = self.static_record(refs=(f'../{secret}',))
        path = self.write_record(record, 'secret-invalid.json')
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), env=self.env)
        self.assertEqual(process.returncode, 2)
        self.assertNotIn(secret, process.stdout)
        self.assertNotIn(secret, process.stderr)
        reply = reply_from(process, code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertLessEqual(len(reply['errors'][0]['message']), 200)
        self.assertNotIn('\n', reply['errors'][0]['message'])

        script = self.failure_script(
            message=f'OSError with {secret} must not escape')
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(self.write_record(self.static_record()).relative_to(
                self.project)), env=self.env, script=script)
        self.assertEqual(process.returncode, 4)
        self.assertNotIn(secret, process.stdout)
        self.assertNotIn(secret, process.stderr)
        reply = reply_from(process, code=4)
        self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')


class EvidenceRollbackTests(ReviewCliTestCase):
    def test_failed_state_write_removes_the_archive_and_removes_dirs(self):
        run_dir = self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        script = self.failure_script()
        path = self.write_record(self.static_record())
        out = self.call_script(
            script, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertFalse((run_dir / 'evidence').exists())
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['static']['status'],
            'PENDING')
        retry = self.evidence(self.static_record())
        self.assertEqual(retry['data']['stage_status'], 'COMPLETED')

    def test_failure_after_state_replace_restores_state_and_archive(self):
        run_dir = self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        old_state = (run_dir / 'state.json').read_bytes()
        script = self.failure_script(after=True)
        path = self.write_record(self.static_record())
        out = self.call_script(
            script, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertEqual((run_dir / 'state.json').read_bytes(), old_state)
        self.assertFalse((run_dir / 'evidence').exists())
        retry = self.evidence(self.static_record())
        self.assertEqual(retry['data']['stage_status'], 'COMPLETED')

    def test_verdict_write_failure_restores_previous_verdict_and_state(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        script = self.failure_script()
        out = self.call_script(script, 'verdict', 'FIND-001', code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertFalse(verdict_path.exists())
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['status'],
            'PENDING')
        retry = self.call('verdict', 'FIND-001')
        self.assertEqual(retry['data']['verdict'], 'CONFIRMED')

        replacement = self.static_record(record_id='STATIC-002')
        old_bytes = verdict_path.read_bytes()
        old_hash = sha256_hex(old_bytes)
        self.archive_static(replacement)
        history = (run_dir / 'findings/FIND-001/history'
                   / f'verdict-{old_hash}.json')
        self.assertEqual(history.read_bytes(), old_bytes)
        self.assertFalse(verdict_path.exists())
        before = self.tree_hashes(self.workspace)
        script = self.failure_script(after=True)
        out = self.call_script(script, 'verdict', 'FIND-001', code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertFalse(verdict_path.exists())
        self.assertEqual(history.read_bytes(), old_bytes)
        saved = self.read_json(run_dir / 'state.json')
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['status'],
            'PENDING')
        retry = self.call('verdict', 'FIND-001')
        self.assertTrue(retry['data']['changed'])
        doc = self.read_json(verdict_path)
        validate_verdict(doc)
        self.assertIn('evidence/STATIC-002/record.json', doc['refs'])
        self.assertNotIn('evidence/STATIC-001/record.json', doc['refs'])


class VerdictTrustTests(ReviewCliTestCase):
    def test_state_pin_mismatch_rejects_self_consistent_tampered_archive(self):
        run_dir = self.init_with_finding()
        self.archive_pair(
            static=self.static_record(verdict='LIKELY_TRUE'),
            dynamic=self.dynamic_record(record_observation(
                'COMPLETED', 1, 'COMPLETED', True, True)))
        first = self.call('verdict', 'FIND-001')
        self.assertEqual(first['data']['verdict'], 'CONFIRMED')
        self.assertEqual(first['data']['basis'], 'DYNAMIC_ONLY')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        old_hash = sha256_hex(old_bytes)

        archive = run_dir / 'evidence/STATIC-001'
        record = self.read_json(archive / 'record.json')
        record['static']['verdict'] = 'CONFIRMED'
        record_bytes, manifest_bytes = self.rewrite_archive_record(
            run_dir, 'STATIC-001', record)
        manifest = self.read_json(archive / 'manifest.json')
        self.assertEqual(manifest['record_sha256'], sha256_hex(record_bytes))
        saved = self.read_json(run_dir / 'state.json')
        pinned = saved['findings']['FIND-001']['stages']['static']['evidence']
        self.assertNotEqual(pinned['record_sha256'], manifest['record_sha256'])
        self.assertNotEqual(
            pinned['manifest_sha256'], sha256_hex(manifest_bytes))

        from cli_review import load_archived_record
        self.assertEqual(
            load_archived_record(run_dir, 'STATIC-001')['record'][
                'static']['verdict'], 'CONFIRMED')

        pending = self.call('verdict', 'FIND-001')
        self.assertTrue(pending['success'])
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertNotEqual(pending['data']['status'], 'FINAL')
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      pending['data']['review_reasons'])
        self.assertFalse(verdict_path.exists())
        history = (run_dir / 'findings/FIND-001/history'
                   / f'verdict-{old_hash}.json')
        self.assertEqual(history.read_bytes(), old_bytes)

        gap = 'The static archive did not match the state-pinned digest.'
        self.evidence(self.review_record(gaps=[gap]))
        after_review = self.call('verdict', 'FIND-001')
        self.assertTrue(after_review['success'])
        self.assertNotEqual(after_review['data']['status'], 'FINAL')
        self.assertNotEqual(after_review['data'].get('verdict'), 'CONFIRMED')
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      after_review['data']['review_reasons'])
        self.assertIn(gap, after_review['data']['missing_info'])
        self.assertFalse(verdict_path.exists())

        self.archive_static(self.static_record(record_id='STATIC-002'))
        recovered = self.call('verdict', 'FIND-001')
        self.assertEqual(recovered['data']['status'], 'FINAL')
        self.assertEqual(recovered['data']['verdict'], 'CONFIRMED')
        self.assertEqual(recovered['data']['static_verdict'], 'CONFIRMED')
        self.assertEqual(recovered['data']['record_ids']['static'],
                         'STATIC-002')
        doc = self.read_json(verdict_path)
        validate_verdict(doc)
        self.assertIn('evidence/STATIC-002/record.json', doc['refs'])
        self.assertNotIn('evidence/STATIC-001/record.json', doc['refs'])


class CrashStackArchiveTests(ReviewCliTestCase):
    def crash_stack_record(self, *, total_frames=40, record_id='DYNAMIC-001',
                           observation=None, coverage='full'):
        crash_stack, _, artifacts = crash_stack_valid_case(total_frames)
        self.write_input('logs/run.txt', artifacts['logs/asan.log'])
        crash_stack['source_log_ref'] = 'logs/run.txt'
        if observation is None:
            observation = record_observation(
                'COMPLETED', 1, 'COMPLETED', True, True)
        record = self.dynamic_record(
            observation, record_id=record_id, coverage=coverage)
        record['dynamic']['crash_stack'] = crash_stack
        return record

    @staticmethod
    def alter_last(text):
        return text[:-1] + ('X' if text[-1] != 'X' else 'Y')

    def test_valid_crash_stack_archives_and_reloads(self):
        run_dir = self.init_with_finding()
        record = self.crash_stack_record()
        out = self.evidence(record)
        self.assertEqual(out['data']['kind'], 'dynamic')

        archived = self.read_json(
            run_dir / 'evidence/DYNAMIC-001/record.json')
        self.assertEqual(archived['dynamic']['crash_stack'],
                         record['dynamic']['crash_stack'])
        loaded = cli_review.load_archived_record(run_dir, 'DYNAMIC-001')
        self.assertEqual(
            loaded['record']['dynamic']['crash_stack'],
            record['dynamic']['crash_stack'])
        validated = self.call('validate')
        self.assertTrue(validated['data']['valid'])
        self.assertEqual(validated['data']['errors'], [])

    def test_invalid_crash_stack_is_rejected_before_any_write(self):
        run_dir = self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        bad = self.crash_stack_record(record_id='DYNAMIC-BAD')
        bad['dynamic']['crash_stack']['head_frames'][0] = self.alter_last(
            bad['dynamic']['crash_stack']['head_frames'][0])

        out = self.evidence(bad, name='bad-crash-stack.json', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertIn('crash_stack provenance', out['errors'][0]['message'])
        self.assertIn('head frame 0', out['errors'][0]['message'])
        self.assertFalse((run_dir / 'evidence/DYNAMIC-BAD').exists())
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_non_reproduced_or_control_crash_stacks_are_rejected(self):
        run_dir = self.init_with_finding()
        before = self.tree_hashes(self.workspace)
        cases = (
            ('NOT_REPRODUCED',
             record_observation('COMPLETED', 0, 'COMPLETED', True, False),
             'full'),
            ('NOT_COVERED',
             record_observation('COMPLETED', 0, 'COMPLETED', False, False),
             'uncovered'),
            ('INCONCLUSIVE',
             record_observation('COMPLETED', 0, 'COMPLETED', False, True),
             'uncovered'),
        )
        for record_id, observation, coverage in cases:
            with self.subTest(record_id=record_id):
                record = self.crash_stack_record(
                    record_id=record_id, observation=observation,
                    coverage=coverage)
                self.assertNotEqual(
                    record['dynamic']['dynamic_verdict'], 'REPRODUCED')
                out = self.evidence(
                    record, name=f'{record_id.lower()}.json', code=2)
                self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertIn('crash_stack provenance',
                              out['errors'][0]['message'])
                self.assertFalse(
                    (run_dir / 'evidence' / record_id).exists())
                self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_dynamic_record_without_crash_stack_still_archives(self):
        run_dir = self.init_with_finding()
        record = self.dynamic_record(record_observation(
            'COMPLETED', 1, 'COMPLETED', True, True))
        out = self.evidence(record)
        self.assertEqual(out['data']['kind'], 'dynamic')
        archived = self.read_json(
            run_dir / 'evidence/DYNAMIC-001/record.json')
        self.assertNotIn('crash_stack', archived['dynamic'])
        loaded = cli_review.load_archived_record(run_dir, 'DYNAMIC-001')
        self.assertNotIn('crash_stack', loaded['record']['dynamic'])

    def test_tampered_archived_crash_stack_is_invalid_on_reload(self):
        run_dir = self.init_with_finding()
        record = self.crash_stack_record()
        out = self.evidence(record)
        self.assertEqual(out['data']['kind'], 'dynamic')
        archive = run_dir / 'evidence/DYNAMIC-001'

        # Untouched archived bytes validate before any rewrite.
        self.assertTrue(
            cli_review._inspect_archive(run_dir, 'DYNAMIC-001')['valid'])
        loaded = cli_review.load_archived_record(run_dir, 'DYNAMIC-001')
        self.assertEqual(
            loaded['record']['dynamic']['crash_stack'],
            record['dynamic']['crash_stack'])

        # Positive control: a self-consistent canonical rewrite of the same
        # record and manifest still passes all pre-existing archive checks.
        original = self.read_json(archive / 'record.json')
        self.rewrite_archive_record(run_dir, 'DYNAMIC-001', original)
        self.assertEqual(
            (archive / 'manifest.json').read_bytes(),
            state._serialize(self.read_json(archive / 'manifest.json')))
        self.assertTrue(
            cli_review._inspect_archive(run_dir, 'DYNAMIC-001')['valid'])

        tampered = self.read_json(archive / 'record.json')
        tampered['dynamic']['crash_stack']['head_frames'][0] = (
            self.alter_last(
                tampered['dynamic']['crash_stack']['head_frames'][0]))
        record_bytes, manifest_bytes = self.rewrite_archive_record(
            run_dir, 'DYNAMIC-001', tampered)
        manifest = self.read_json(archive / 'manifest.json')
        self.assertEqual(manifest['record_sha256'],
                         sha256_hex(record_bytes))
        self.assertEqual(manifest['record_size'], len(record_bytes))
        self.assertEqual(
            (archive / 'manifest.json').read_bytes(),
            state._serialize(manifest))
        self.assertEqual(
            [item['ref'] for item in manifest['refs']], ['logs/run.txt'])
        self.assertEqual(
            (run_dir / manifest['refs'][0]['blob_ref']).read_bytes(),
            (self.inputs / 'logs/run.txt').read_bytes())

        inspected = cli_review._inspect_archive(run_dir, 'DYNAMIC-001')
        self.assertFalse(inspected['valid'])
        self.assertEqual(inspected['kind'], 'dynamic')
        self.assertEqual(
            inspected['record']['dynamic']['crash_stack'],
            tampered['dynamic']['crash_stack'])
        with self.assertRaises(ValueError):
            cli_review.load_archived_record(run_dir, 'DYNAMIC-001')
        self.assertEqual(cli_review.list_archived_records(run_dir), [])


class CrashStackProjectionTests(ReviewCliTestCase):
    @staticmethod
    def public_stack(candidate):
        expected = copy.deepcopy(candidate)
        expected['head_frames'] = expected['head_frames'][:20]
        expected['tail_frames'] = []
        expected['omitted_frames'] = (expected['total_frames']
                                      - len(expected['head_frames']))
        expected['source_spans'] = [
            span for span in expected['source_spans']
            if span['part'] != 'tail']
        expected['layout'] = 'head20-v1'
        return expected

    def crash_stack_for_run(self, *, total_frames=40):
        crash_stack, _, artifacts = crash_stack_valid_case(total_frames)
        self.write_input('logs/run.txt', artifacts['logs/asan.log'])
        crash_stack['source_log_ref'] = 'logs/run.txt'
        return crash_stack

    def reproduced_record_with_crash_stack(self, *, record_id='DYNAMIC-001',
                                           total_frames=40):
        record = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True),
            record_id=record_id)
        record['dynamic']['crash_stack'] = self.crash_stack_for_run(
            total_frames=total_frames)
        return record

    def archive_confirmed_pair_with_crash_stack(self):
        dynamic = self.reproduced_record_with_crash_stack()
        self.archive_pair(static=self.static_record(), dynamic=dynamic)
        return dynamic

    def v2_dynamic_record(self, *, total_frames=40,
                          record_id='DYNAMIC-001'):
        crash_stack, _, artifacts = crash_stack_v2_case(total_frames)
        self.write_input('logs/run.txt', artifacts['logs/asan.log'])
        self.write_input(
            'logs/symbols.json', artifacts['logs/symbols.json'])
        crash_stack['source_log_ref'] = 'logs/run.txt'
        record = self.dynamic_record(
            record_observation(
                'COMPLETED', 1, 'COMPLETED', True, True),
            record_id=record_id,
            refs=['logs/run.txt', 'logs/symbols.json'],
            coverage='full')
        record['dynamic']['crash_stack'] = crash_stack
        return record

    def summary_row(self, run_dir, finding_id='FIND-001'):
        envelope = self.read_json(Path(run_dir) / 'reports/summary.json')
        return next(row for row in envelope['rows']
                    if row['id'] == finding_id)

    def test_confirmed_report_projects_exact_reviewed_crash_stack(self):
        run_dir = self.init_with_finding()
        dynamic = self.archive_confirmed_pair_with_crash_stack()

        resolved = self.call('verdict', 'FIND-001')
        self.assertEqual(resolved['data']['status'], 'FINAL')
        self.assertEqual(resolved['data']['verdict'], 'CONFIRMED')
        self.assertEqual(resolved['data']['basis'], 'BOTH')
        reported = self.call('report', '--locale', 'zh-CN')
        self.assertTrue(reported['data']['complete'])

        row = self.summary_row(run_dir)
        raw = dynamic['dynamic']['crash_stack']
        expected = self.public_stack(raw)
        self.assertEqual(row['crash_stack'], expected)
        self.assertEqual(row['crash_stack']['layout'], 'head20-v1')
        self.assertEqual(len(row['crash_stack']['head_frames']), 20)
        self.assertEqual(row['crash_stack']['tail_frames'], [])
        self.assertEqual(row['crash_stack']['total_frames'], 40)
        self.assertEqual(row['crash_stack']['omitted_frames'], 20)
        self.assertEqual(
            [span['part'] for span in row['crash_stack']['source_spans']],
            ['error', 'head', 'summary'])
        # The archived excerpt is not rewritten into the public layout.
        archived = self.read_json(
            run_dir / 'evidence/DYNAMIC-001/record.json')
        self.assertEqual(archived['dynamic']['crash_stack'], raw)
        self.assertEqual(len(raw['tail_frames']), 10)
        self.assertEqual(raw['omitted_frames'], 10)

        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        verdict_doc = self.read_json(verdict_path)
        self.assertEqual(row['evidence_record_ids'],
                         verdict_doc['extensions']['evidence_record_ids'])
        self.assertEqual(row['evidence_refs'], verdict_doc['refs'])
        self.assertEqual(row['verdict_ref'], 'findings/FIND-001/verdict.json')
        self.assertEqual(row['verdict_sha256'],
                         sha256_hex(verdict_path.read_bytes()))

        # Only the reviewed structured excerpt was copied, never surrounding
        # raw-log lines or omitted frames.
        summary_text = (
            run_dir / 'reports/summary.json').read_text('utf-8')
        self.assertNotIn('unrelated preamble', summary_text)
        self.assertNotIn('unrelated callback', summary_text)
        self.assertNotIn('synthetic_frame_20', summary_text)
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_incomplete_and_non_confirmed_rows_never_expose_crash_stack(self):
        run_dir = self.init_with_finding()
        dynamic = self.archive_confirmed_pair_with_crash_stack()

        reported = self.call('report')
        row = self.summary_row(run_dir)
        self.assertFalse(reported['data']['complete'])
        self.assertNotIn('final_verdict', row)
        self.assertNotIn('crash_stack', row)

        state_doc = self.read_json(run_dir / 'state.json')
        finding = self.read_json(run_dir / 'findings/FIND-001/finding.json')
        finding_state = state_doc['findings']['FIND-001']
        candidate = dynamic['dynamic']['crash_stack']

        for verdict_value in ('LIKELY_TRUE', 'INCONCLUSIVE', 'REVIEW', None):
            with self.subTest(verdict=verdict_value):
                verdict = (None if verdict_value is None
                           else {'verdict': verdict_value})
                projected = cli_reports._project_row(
                    finding, finding_state, verdict,
                    crash_stack=candidate)
                self.assertNotIn('crash_stack', projected)

        rows = cli_reports._build_rows(
            state_doc, {'FIND-001': finding},
            {'FIND-001': {'doc': {'verdict': 'LIKELY_TRUE'},
                          'sha256': 'a' * 64}},
            trusted_crash_stacks={'FIND-001': candidate})
        self.assertNotIn('crash_stack', rows[0])

        # A confirmed verdict without a supplied candidate must not derive the
        # excerpt from the verdict or any other field.
        confirmed_without_candidate = cli_reports._project_row(
            finding, finding_state,
            {'verdict': 'CONFIRMED', 'crash_stack': candidate,
             'extensions': {'crash_stack': candidate}},
            crash_stack=None)
        self.assertNotIn('crash_stack', confirmed_without_candidate)

        confirmed = cli_reports._project_row(
            finding, finding_state, {'verdict': 'CONFIRMED'},
            crash_stack=candidate)
        self.assertEqual(confirmed['crash_stack'],
                         self.public_stack(candidate))
        self.assertIsNot(confirmed['crash_stack'], candidate)
        self.assertEqual(candidate['tail_frames'],
                         dynamic['dynamic']['crash_stack']['tail_frames'])

    def test_replacing_dynamic_branch_removes_old_excerpt_after_reverdict(self):
        run_dir = self.init_with_finding()
        old = self.archive_confirmed_pair_with_crash_stack()
        self.assertEqual(
            self.call('verdict', 'FIND-001')['data']['verdict'], 'CONFIRMED')
        self.call('report', '--locale', 'zh-CN')
        self.assertEqual(self.summary_row(run_dir)['crash_stack'],
                         self.public_stack(old['dynamic']['crash_stack']))

        replacement = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True),
            record_id='DYNAMIC-002')
        archived = self.evidence(replacement)
        self.assertEqual(archived['data']['id'], 'DYNAMIC-002')
        self.assertEqual(archived['data']['kind'], 'dynamic')

        resolved = self.call('verdict', 'FIND-001')
        self.assertEqual(resolved['data']['status'], 'FINAL')
        self.assertEqual(resolved['data']['verdict'], 'CONFIRMED')
        self.assertEqual(resolved['data']['record_ids']['dynamic'],
                         'DYNAMIC-002')
        reported = self.call('report', '--locale', 'zh-CN')
        self.assertTrue(reported['data']['complete'])

        row = self.summary_row(run_dir)
        self.assertNotIn('crash_stack', row)
        self.assertEqual(row['evidence_record_ids']['dynamic'], 'DYNAMIC-002')

        verdict_doc = self.read_json(
            run_dir / 'findings/FIND-001/verdict.json')
        self.assertEqual(
            verdict_doc['extensions']['evidence_record_ids']['dynamic'],
            'DYNAMIC-002')
        self.assertNotIn('evidence/DYNAMIC-001/record.json',
                         verdict_doc['refs'])
        self.assertTrue(
            (run_dir / 'evidence/DYNAMIC-001/record.json').is_file())
        state_doc = self.read_json(run_dir / 'state.json')
        dynamic_stage = state_doc['findings']['FIND-001']['stages']['dynamic']
        self.assertEqual(dynamic_stage['evidence']['record_id'],
                         'DYNAMIC-002')
        self.assertIn(
            'DYNAMIC-001',
            [entry.get('record_id')
             for entry in dynamic_stage.get('history', [])])
        self.assertTrue(self.call('validate')['data']['valid'])

    def test_repeated_report_is_idempotent_and_tampered_excerpt_is_stale(self):
        run_dir = self.init_with_finding()
        dynamic = self.archive_confirmed_pair_with_crash_stack()
        self.call('verdict', 'FIND-001')
        first = self.call('report')
        self.assertTrue(first['data']['complete'])
        summary_path = run_dir / 'reports/summary.json'
        first_bytes = summary_path.read_bytes()

        again = self.call('report')
        self.assertFalse(again['data']['changed'])
        self.assertEqual(summary_path.read_bytes(), first_bytes)
        self.assertTrue(self.call('validate')['data']['valid'])

        document = self.read_json(summary_path)
        row = next(row for row in document['rows']
                   if row['id'] == 'FIND-001')
        self.assertEqual(row['crash_stack'],
                         self.public_stack(dynamic['dynamic']['crash_stack']))
        row['crash_stack']['head_frames'][0] = (
            row['crash_stack']['head_frames'][0] + ' TAMPERED')
        summary_path.write_bytes(
            (json.dumps(document, ensure_ascii=False, indent=2,
                        sort_keys=True) + '\n').encode('utf-8'))

        validated = self.call('validate', code=3)
        self.assertFalse(validated['data']['valid'])
        errors = validated['data']['errors']
        self.assertIn('REPORT_ARTIFACT_MISMATCH',
                      {error['code'] for error in errors})
        self.assertTrue(any(
            error['check'] == 'report.freshness'
            and error['code'] == 'REPORT_STALE' for error in errors))

        regenerated = self.call('report')
        self.assertTrue(regenerated['data']['changed'])
        self.assertEqual(summary_path.read_bytes(), first_bytes)
        self.assertEqual(self.summary_row(run_dir)['crash_stack'],
                         self.public_stack(dynamic['dynamic']['crash_stack']))
        self.assertTrue(self.call('validate')['data']['valid'])


    def test_confirmed_public_stack_is_bounded_to_head20_for_all_layouts(self):
        for total in (1, 19, 20, 21, 30, 31, 249):
            with self.subTest(total_frames=total):
                run_dir = self.init_with_finding()
                dynamic = self.reproduced_record_with_crash_stack(
                    total_frames=total)
                self.archive_pair(
                    static=self.static_record(), dynamic=dynamic)
                resolved = self.call('verdict', 'FIND-001')
                self.assertEqual(resolved['data']['verdict'], 'CONFIRMED')
                raw = dynamic['dynamic']['crash_stack']
                archive_path = (run_dir / 'evidence/DYNAMIC-001/record.json')
                archive_bytes = archive_path.read_bytes()

                reported = self.call('report')
                self.assertTrue(reported['data']['complete'])
                row = self.summary_row(run_dir)
                stack = row['crash_stack']
                shown = min(total, 20)
                self.assertEqual(stack['layout'], 'head20-v1')
                self.assertEqual(len(stack['head_frames']), shown)
                self.assertEqual(stack['head_frames'], raw['head_frames'][:20])
                self.assertEqual(stack['tail_frames'], [])
                self.assertEqual(stack['total_frames'], total)
                self.assertEqual(stack['omitted_frames'], total - shown)
                self.assertEqual(
                    stack['source_spans'],
                    [span for span in raw['source_spans']
                     if span['part'] != 'tail'])
                self.assertEqual(stack['source_log_ref'],
                                 raw['source_log_ref'])
                self.assertNotIn('tail', {span['part']
                                          for span in stack['source_spans']})

                summary_text = (run_dir / 'reports/summary.json').read_text(
                    'utf-8')
                for frame in raw['tail_frames']:
                    self.assertNotIn(frame, summary_text)
                # The raw archive and its validator remain on the old layout.
                self.assertEqual(archive_path.read_bytes(), archive_bytes)
                archived = self.read_json(archive_path)
                self.assertEqual(archived['dynamic']['crash_stack'], raw)
                self.assertTrue(self.call('validate')['data']['valid'])

    def test_confirmed_v2_stack_keeps_head10_tail10_annotations_and_layout(self):
        run_dir = self.init_with_finding()
        dynamic = self.v2_dynamic_record(total_frames=40)
        raw = dynamic['dynamic']['crash_stack']
        self.assertEqual(raw['layout'], 'head10-tail10-v1')
        self.assertEqual(len(raw['head_frames']), 10)
        self.assertEqual(len(raw['tail_frames']), 10)
        self.assertEqual(raw['omitted_frames'], 20)
        self.archive_pair(static=self.static_record(), dynamic=dynamic)
        resolved = self.call('verdict', 'FIND-001')
        self.assertEqual(resolved['data']['verdict'], 'CONFIRMED')

        reported = self.call('report', '--locale', 'zh-CN')
        self.assertTrue(reported['data']['complete'])
        row = self.summary_row(run_dir)
        stack = row['crash_stack']
        self.assertEqual(stack['layout'], 'head10-tail10-public-v1')
        self.assertEqual(stack['head_frames'], raw['head_frames'])
        self.assertEqual(stack['tail_frames'], raw['tail_frames'])
        self.assertEqual(len(stack['head_frames']), 10)
        self.assertEqual(len(stack['tail_frames']), 10)
        self.assertEqual(stack['total_frames'], 40)
        self.assertEqual(stack['omitted_frames'], 20)
        self.assertEqual(
            [span['part'] for span in stack['source_spans']],
            ['error', 'head', 'tail', 'summary'])
        self.assertEqual(stack['source_annotations'],
                         raw['source_annotations'])
        self.assertEqual(stack['symbolization'], raw['symbolization'])
        self.assertEqual(stack['error_type'], 'stack-overflow')

        # The archive stays on the writable raw layout and is not rewritten.
        archived = self.read_json(
            run_dir / 'evidence/DYNAMIC-001/record.json')
        self.assertEqual(archived['dynamic']['crash_stack'], raw)
        self.assertEqual(archived['dynamic']['crash_stack']['layout'],
                         'head10-tail10-v1')
        self.assertTrue(self.call('validate')['data']['valid'])


class IndependentReviewBindingTests(ReviewCliTestCase):
    def test_version_bump_gets_one_new_review_and_resubmit_count_is_actual(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.assertEqual(
            self.evidence(self.review_record())['data']['review_count'], 1)
        self.set_finding_version(run_dir, 'v2')

        wrong_version = self.call('verdict', 'FIND-001')
        self.assertEqual(wrong_version['data']['status'], 'REVIEW_REQUIRED')
        self.assertEqual(wrong_version['data']['reviews'], 0)
        self.assertIn('VERSION_MISMATCH',
                      wrong_version['data']['review_reasons'])

        gap = 'The v2 independent review found an unresolved gap.'
        second = self.review_record(
            record_id='REVIEW-002', version='v2', gaps=[gap])
        archived = self.evidence(second)
        self.assertEqual(archived['data']['id'], 'REVIEW-002')
        self.assertEqual(archived['data']['review_count'], 1)
        before = self.tree_hashes(self.workspace)
        third = self.review_record(record_id='REVIEW-003', version='v2')
        blocked = self.evidence(third, code=3)
        self.assertEqual(blocked['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)

        again = self.evidence(second)
        self.assertTrue(again['data']['idempotent'])
        self.assertFalse(again['data']['changed'])
        self.assertEqual(again['data']['review_count'], 1)
        self.assertEqual(self.tree_hashes(self.workspace), before)

        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['reviews'], 1)
        self.assertEqual(final['data']['record_ids']['reviews'],
                         ['REVIEW-002'])
        self.assertIn(gap, final['data']['missing_info'])
        self.assertIn('VERSION_MISMATCH', final['data']['review_reasons'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['extensions']['review_record_ids'],
                         ['REVIEW-002'])

    def test_invalid_review_archive_neither_counts_nor_blocks_a_valid_review(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.evidence(self.review_record())
        manifest = self.read_json(
            run_dir / 'evidence/REVIEW-001/manifest.json')
        (run_dir / manifest['refs'][0]['blob_ref']).unlink()

        gap = 'A valid v1 review replaces the damaged review archive.'
        replacement = self.review_record(
            record_id='REVIEW-002', gaps=[gap])
        archived = self.evidence(replacement)
        self.assertEqual(archived['data']['id'], 'REVIEW-002')
        self.assertEqual(archived['data']['review_count'], 1)

        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['reviews'], 1)
        self.assertIn('INVALID_EVIDENCE_REFERENCE',
                      final['data']['review_reasons'])
        self.assertIn(gap, final['data']['missing_info'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertEqual(doc['extensions']['review_record_ids'],
                         ['REVIEW-002'])

        before = self.tree_hashes(self.workspace)
        again = self.evidence(replacement)
        self.assertTrue(again['data']['idempotent'])
        self.assertEqual(again['data']['review_count'], 1)
        self.assertEqual(self.tree_hashes(self.workspace), before)


class EvidenceConflictAndLimitationTests(ReviewCliTestCase):
    def test_dynamic_conflict_survives_a_static_limitation(self):
        run_dir = self.init_with_finding()
        conflict = record_observation(
            'COMPLETED', 0, 'COMPLETED', False, True)
        self.archive_dynamic(
            None, record=self.dynamic_record(conflict, coverage='uncovered'))
        reason = 'No authorized static source snapshot was available.'
        gap = 'The static branch is an explicit limitation.'
        self.evidence(self.limitation_record(
            branch='static', status='SKIPPED', reason=reason, gaps=[gap]))
        final = self.call('verdict', 'FIND-001')
        data = final['data']
        self.assertEqual(data['status'], 'FINAL')
        self.assertEqual(data['verdict'], 'INCONCLUSIVE')
        self.assertEqual(data['basis'], 'NONE')
        self.assertTrue(data['evidence_conflict'])
        self.assertIn('EVIDENCE_CONFLICT', data['review_reasons'])
        self.assertIn(reason, data['missing_info'])
        self.assertIn(gap, data['missing_info'])
        doc = self.read_json(run_dir / 'findings/FIND-001/verdict.json')
        validate_verdict(doc)
        self.assertTrue(doc['evidence_conflict'])
        self.assertIn('EVIDENCE_CONFLICT', doc['review_reasons'])
        self.assertEqual(doc['static_status'], 'SKIPPED')
        self.assertIsNone(doc['static_verdict'])
        self.assertEqual(doc['dynamic_verdict'], 'INCONCLUSIVE')
        self.assertEqual(doc['static_limitation'], reason)

    def test_bound_limitation_records_error_for_branch_resolved(self):
        run_dir = self.init_with_finding()
        self.bind_fingerprint(run_dir)
        self.archive_dynamic(None, record=self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True)))
        reason = 'The authorized static source snapshot was unavailable.'
        gap = 'No source snapshot was supplied for static review.'
        archived = self.evidence(self.limitation_record(
            gaps=[gap], reason=reason))
        self.assertEqual(archived['data']['stage'], 'static')
        self.assertEqual(archived['data']['stage_status'], 'SKIPPED')
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['error'], reason)
        self.assertEqual(static['evidence']['record_kind'], 'limitation')
        loaded = state.load_state(run_dir / 'state.json')
        self.assertTrue(state.branch_resolved(loaded, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_current(loaded, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_reusable(
            loaded, run_dir, 'FIND-001', 'static'))
        self.assertIn(('FIND-001', 'judge'), state.ready_actions(loaded))
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(final['data']['static_limitation'], reason)
        self.assertIn(gap, final['data']['missing_info'])
        validate_verdict(self.read_json(
            run_dir / 'findings/FIND-001/verdict.json'))

    def test_unbound_cli_limitation_is_not_current_or_reusable(self):
        run_dir = self.init_with_finding()
        self.archive_dynamic(None, record=self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True)))
        reason = 'Static review was explicitly skipped.'
        self.evidence(self.limitation_record(reason=reason))
        saved = self.read_json(run_dir / 'state.json')
        self.assertIsNone(saved['fingerprint'])
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['error'], reason)
        loaded = state.load_state(run_dir / 'state.json')
        self.assertFalse(state.branch_resolved(loaded, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_current(loaded, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_reusable(
            loaded, run_dir, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_current(loaded, 'FIND-001', 'dynamic'))
        self.assertFalse(state.stage_is_reusable(
            loaded, run_dir, 'FIND-001', 'dynamic'))


class VerdictRetractionTests(ReviewCliTestCase):
    def test_new_branch_evidence_moves_current_verdict_to_history(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        first = self.call('verdict', 'FIND-001')
        self.assertEqual(first['data']['status'], 'FINAL')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        old_hash = sha256_hex(old_bytes)

        replaced = self.archive_static(
            self.static_record(record_id='STATIC-002'))
        self.assertTrue(replaced['data']['changed'])
        self.assertFalse(verdict_path.exists())
        history = (run_dir / 'findings/FIND-001/history'
                   / f'verdict-{old_hash}.json')
        self.assertTrue(history.is_file())
        self.assertEqual(history.read_bytes(), old_bytes)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(len(stages['judge']['history']), 1)
        self.assertEqual(stages['judge']['history'][0]['verdict_sha256'],
                         old_hash)

        final = self.call('verdict', 'FIND-001')
        self.assertTrue(final['data']['changed'])
        self.assertFalse(final['data']['idempotent'])
        self.assertEqual(final['data']['status'], 'FINAL')
        doc = self.read_json(verdict_path)
        validate_verdict(doc)
        self.assertIn('evidence/STATIC-002/record.json', doc['refs'])
        self.assertNotIn('evidence/STATIC-001/record.json', doc['refs'])
        self.assertTrue(history.is_file())

    def test_pending_verdict_after_version_change_retracts_and_resets_judge(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.call('verdict', 'FIND-001')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        old_hash = sha256_hex(old_bytes)
        self.set_finding_version(run_dir, 'v2')

        pending = self.call('verdict', 'FIND-001')
        self.assertEqual(pending['data']['status'], 'REVIEW_REQUIRED')
        self.assertIn('VERSION_MISMATCH', pending['data']['review_reasons'])
        self.assertFalse(verdict_path.exists())
        history = (run_dir / 'findings/FIND-001/history'
                   / f'verdict-{old_hash}.json')
        self.assertEqual(history.read_bytes(), old_bytes)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertIsNone(stages['judge']['evidence'])
        self.assertEqual(stages['judge']['history'][0]['verdict_sha256'],
                         old_hash)
        self.assertEqual(stages['report']['status'], 'PENDING')

        before = self.tree_hashes(self.workspace)
        again = self.call('verdict', 'FIND-001')
        self.assertEqual(again['data']['status'], 'REVIEW_REQUIRED')
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_state_save_failure_keeps_previous_verdict_and_current_state(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.call('verdict', 'FIND-001')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        before = self.tree_hashes(self.workspace)
        script = self.failure_script()
        path = self.write_record(self.static_record(record_id='STATIC-002'))
        out = self.call_script(
            script, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertEqual(verdict_path.read_bytes(), old_bytes)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['judge']['status'], 'COMPLETED')
        self.assertEqual(stages['static']['evidence']['record_id'],
                         'STATIC-001')

    def test_retraction_failure_rolls_back_state_and_new_archive(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.call('verdict', 'FIND-001')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        history_dir = run_dir / 'findings/FIND-001/history'
        history_dir.write_text('not a directory\n', encoding='utf-8')
        before = self.tree_hashes(self.workspace)
        out = self.evidence(
            self.static_record(record_id='STATIC-002'), code=3)
        self.assertEqual(out['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertEqual(verdict_path.read_bytes(), old_bytes)
        self.assertFalse((run_dir / 'evidence/STATIC-002').exists())
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['evidence']['record_id'],
                         'STATIC-001')
        self.assertEqual(stages['judge']['status'], 'COMPLETED')


class EvidenceCrashRecoveryTests(ReviewCliTestCase):
    def test_retry_adopts_archive_after_state_save_death_before_commit(self):
        run_dir = self.init_with_finding()
        record = self.static_record()
        path = self.write_record(record)
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), env=self.env,
            script=self.death_script())
        self.assertEqual(process.returncode, 9)
        self.assertTrue(
            (run_dir / 'evidence/STATIC-001/record.json').is_file())
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'PENDING')
        self.assertEqual(static['evidence_version'], 0)
        self.assertIsNone(static['evidence'])

        retry = self.evidence(record)
        self.assertTrue(retry['data']['changed'])
        self.assertFalse(retry['data']['idempotent'])
        self.assertEqual(retry['data']['stage_status'], 'COMPLETED')
        self.assertEqual(retry['data']['evidence_version'], 1)
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['evidence_version'], 1)
        self.assertEqual(static['evidence']['record_id'], 'STATIC-001')
        self.assertEqual(static['history'], [])
        self.assertEqual(
            saved['findings']['FIND-001']['stages']['judge']['status'],
            'PENDING')
        before = self.tree_hashes(self.workspace)
        again = self.evidence(record)
        self.assertTrue(again['data']['idempotent'])
        self.assertFalse(again['data']['changed'])
        self.assertEqual(again['data']['evidence_version'], 1)
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_retry_after_state_commit_death_is_an_idempotent_noop(self):
        run_dir = self.init_with_finding()
        record = self.static_record()
        path = self.write_record(record)
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), env=self.env,
            script=self.death_script(after=True))
        self.assertEqual(process.returncode, 9)
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'COMPLETED')
        self.assertEqual(static['evidence_version'], 1)
        before = self.tree_hashes(self.workspace)
        retry = self.evidence(record)
        self.assertTrue(retry['data']['idempotent'])
        self.assertFalse(retry['data']['changed'])
        self.assertEqual(retry['data']['evidence_version'], 1)
        self.assertEqual(self.tree_hashes(self.workspace), before)

    def test_retry_adopts_limitation_archive_and_records_its_error(self):
        run_dir = self.init_with_finding()
        self.archive_dynamic(None, record=self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True)))
        reason = 'Static source snapshot remained unavailable.'
        gap = 'Static limitation recovery gap.'
        record = self.limitation_record(reason=reason, gaps=[gap])
        path = self.write_record(record)
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), env=self.env,
            script=self.death_script())
        self.assertEqual(process.returncode, 9)
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'PENDING')
        self.assertEqual(static['evidence_version'], 0)

        retry = self.evidence(record)
        self.assertTrue(retry['data']['changed'])
        self.assertEqual(retry['data']['stage'], 'static')
        self.assertEqual(retry['data']['stage_status'], 'SKIPPED')
        self.assertEqual(retry['data']['evidence_version'], 1)
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'SKIPPED')
        self.assertEqual(static['error'], reason)
        self.assertEqual(static['evidence']['record_kind'], 'limitation')
        self.assertEqual(static['history'], [])

    def test_superseded_archive_id_is_a_conflict_not_adopted(self):
        run_dir = self.init_with_finding()
        self.archive_static(self.static_record(record_id='STATIC-001'))
        self.archive_static(self.static_record(record_id='STATIC-002'))
        before = self.tree_hashes(self.workspace)
        out = self.evidence(
            self.static_record(record_id='STATIC-001'), code=3)
        self.assertEqual(out['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        saved = self.read_json(run_dir / 'state.json')
        static = saved['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['evidence']['record_id'], 'STATIC-002')
        self.assertEqual(static['evidence_version'], 2)


    def test_retry_repairs_a_verdict_body_left_by_death_after_state_commit(self):
        run_dir = self.init_with_finding()
        self.archive_pair()
        self.call('verdict', 'FIND-001')
        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        old_bytes = verdict_path.read_bytes()
        old_hash = sha256_hex(old_bytes)
        replacement = self.static_record(record_id='STATIC-002')
        path = self.write_record(replacement)
        process = invoke(
            self.project, 'evidence', 'FIND-001', '--file',
            str(path.relative_to(self.project)), env=self.env,
            script=self.death_script(after=True))
        self.assertEqual(process.returncode, 9)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['evidence']['record_id'],
                         'STATIC-002')
        self.assertEqual(stages['static']['evidence_version'], 2)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(verdict_path.read_bytes(), old_bytes)

        repaired = self.evidence(replacement)
        self.assertTrue(repaired['data']['changed'])
        self.assertEqual(repaired['data']['evidence_version'], 2)
        self.assertFalse(verdict_path.exists())
        history = (run_dir / 'findings/FIND-001/history'
                   / f'verdict-{old_hash}.json')
        self.assertEqual(history.read_bytes(), old_bytes)
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['evidence_version'], 2)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(len(stages['judge']['history']), 1)
        before = self.tree_hashes(self.workspace)
        again = self.evidence(replacement)
        self.assertTrue(again['data']['idempotent'])
        self.assertFalse(again['data']['changed'])
        self.assertEqual(again['data']['evidence_version'], 2)
        self.assertEqual(self.tree_hashes(self.workspace), before)
        final = self.call('verdict', 'FIND-001')
        self.assertEqual(final['data']['status'], 'FINAL')
        self.assertEqual(final['data']['record_ids']['static'],
                         'STATIC-002')
        doc = self.read_json(verdict_path)
        validate_verdict(doc)
        self.assertIn('evidence/STATIC-002/record.json', doc['refs'])


class CombinedRecordBoundaryTests(ReviewCliTestCase):
    def test_schema_valid_combined_record_is_rejected_with_one_record_per_branch(self):
        self.init_with_finding()
        combined = self.static_record()
        combined.pop('kind')
        dynamic = self.dynamic_record(record_observation(
            'COMPLETED', 1, 'COMPLETED', True, True))
        combined['dynamic'] = dynamic['dynamic']
        validate_document('evidence', combined)
        before = self.tree_hashes(self.workspace)
        out = self.evidence(combined, name='combined.json', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertIn('one record per branch', out['errors'][0]['message'])
        self.assertEqual(self.tree_hashes(self.workspace), before)


if __name__ == '__main__':
    unittest.main()

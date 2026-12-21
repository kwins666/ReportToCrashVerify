"""Task 4 CLI tests: unattended attribution record/compare/adjudicate/status."""

import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import rtc


CREATED = '2026-12-21T03:00:00Z'
ADJ_CREATED = '2026-12-21T04:00:00Z'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class AttributionCliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.project = self.root / 'project'
        self.project.mkdir()
        self.home = self.root / 'home'
        self.home.mkdir()
        self.workspace = self.root / 'workspace'
        environment = mock.patch.dict(
            os.environ, {'HOME': str(self.home)})
        environment.start()
        self.addCleanup(environment.stop)
        self.pairs = {}

        initialized = self.call(
            'init', '--project', str(self.project),
            '--output', str(self.workspace), '--mode', 'auto')
        self.run_id = initialized['run_id']
        self.run_dir = Path(initialized['data']['run_dir'])
        self.findings = [f'FIND-{number:03d}' for number in range(1, 6)]
        self.import_findings(self.findings)

    # -- CLI and fixture helpers -----------------------------------------

    def call(self, *args, code=0):
        output = io.StringIO()
        actual = rtc.main(list(args), stdout=output)
        raw = output.getvalue()
        try:
            reply = json.loads(raw)
        except ValueError:
            self.fail('expected one JSON envelope, got {!r}'.format(raw))
        self.assertEqual(actual, code, raw)
        self.assertEqual(
            set(reply), {'success', 'run_id', 'data', 'warnings', 'errors'})
        self.assertEqual(reply['success'], code == 0, raw)
        return reply

    def common(self):
        return [
            '--project', str(self.project), '--output', str(self.workspace),
            '--run', self.run_id,
        ]

    def attr(self, *args, code=0):
        return self.call('attribution', *args, *self.common(), code=code)

    def write_json_file(self, name, value):
        path = self.root / name
        path.write_text(
            json.dumps(value, ensure_ascii=False), encoding='utf-8')
        return path

    def import_findings(self, finding_ids):
        issues = []
        mapping = []
        for index, finding_id in enumerate(finding_ids):
            number = int(finding_id.rsplit('-', 1)[1])
            description = 'Synthetic review claim {}.'.format(number)
            issues.append({'description': description})
            mapping.append({
                'pointer': '/issues/{}/description'.format(index),
                'path': 'src/example{}.c'.format(number),
                'start_line': 10 + index,
                'type': 'CWE-787',
                'cwe': ['CWE-787'],
                'severity': 'HIGH',
                'rule_id': 'R-{}'.format(number),
                'version': 'v1',
                'function': 'parse',
                'title': 'Synthetic finding {}'.format(number),
                'description': description,
            })
        report = self.write_json_file('report.json', {'issues': issues})
        imported = self.call(
            'import', '--format', 'json', '--file', str(report),
            '--mapping', json.dumps(mapping, ensure_ascii=False),
            *self.common())
        self.assertEqual(imported['data']['total'], len(finding_ids))

    def material_ref(self, finding_id):
        path = self.run_dir / 'findings' / finding_id / 'finding.json'
        return {
            'id': 'findings/{}/finding.json'.format(finding_id),
            'sha256': sha256(path.read_bytes()),
        }

    def opinion_document(
            self, finding_id, kind, owner, record_id, *, extra=None):
        document = {
            'version': 1,
            'id': record_id,
            'run_id': self.run_id,
            'finding_id': finding_id,
            'kind': kind,
            'created_at': CREATED,
            'actor': 'actor-' + kind.lower(),
            'owner': owner,
            'confidence': 'HIGH',
            'private_reason': 'PRIVATE_SENTINEL ' + kind,
            'public_basis': 'Synthetic public basis for ' + finding_id + '.',
        }
        if extra:
            document.update(extra)
        return document

    def record_opinion(
            self, finding_id, kind, owner, record_id, *, extra=None):
        path = self.write_json_file(
            'input-{}.json'.format(record_id),
            self.opinion_document(
                finding_id, kind, owner, record_id, extra=extra))
        reply = self.attr(
            'record', '--finding', finding_id, '--file', str(path))
        return reply['data']['record']

    def pair(self, finding_id, executor_owner, blind_owner):
        number = int(finding_id.rsplit('-', 1)[1])
        executor = self.record_opinion(
            finding_id, 'EXECUTOR', executor_owner,
            'ATT-EXECUTOR-{}'.format(number))
        blind = self.record_opinion(
            finding_id, 'BLIND', blind_owner,
            'ATT-BLIND-{}'.format(number))
        comparison_id = 'ATT-COMPARE-{}'.format(number)
        reply = self.attr(
            'compare', '--finding', finding_id,
            '--executor', executor['id'], '--blind', blind['id'],
            '--id', comparison_id, '--actor', 'comparison-host',
            '--created-at', CREATED,
            '--public-difference',
            'Public difference for {}.'.format(finding_id))
        value = {
            'executor': executor,
            'blind': blind,
            'comparison': reply['data']['record'],
        }
        self.pairs[finding_id] = value
        return value

    def stored_record_bytes(self, finding_id, record_id):
        path = (self.run_dir / 'attribution' / finding_id
                / (record_id + '.json'))
        return path.read_bytes()

    def adjudicate(
            self, finding_id, decision, *, adjudication_id, rationale,
            supersedes=None, forged_dependencies=False):
        comparison = self.pairs[finding_id]['comparison']
        comparison_bytes = self.stored_record_bytes(
            finding_id, comparison['id'])
        comparison_document = json.loads(
            comparison_bytes.decode('utf-8'))
        draft = {
            'version': 1,
            'kind': 'ADJUDICATION',
            'id': adjudication_id,
            'run_id': self.run_id,
            'finding_id': finding_id,
            'actor': 'human-reviewer',
            'created_at': ADJ_CREATED,
            'decision': decision,
            'rationale': rationale,
            'evidence_refs': [self.material_ref(finding_id)],
            'comparison': {
                'id': comparison['id'],
                'sha256': sha256(comparison_bytes),
            },
            'review_refs': comparison_document['opinions'],
            'supersedes': supersedes,
        }
        if forged_dependencies:
            draft['dependencies'] = [{
                'id': 'forged-dependency',
                'sha256': '0' * 64,
            }]
        path = self.write_json_file(
            'input-{}.json'.format(adjudication_id), draft)
        reply = self.attr(
            'adjudicate', '--finding', finding_id, '--file', str(path))
        return draft, reply['data']['record']

    def adjudication_reference(self, finding_id, record_id):
        return {
            'id': record_id,
            'sha256': sha256(self.stored_record_bytes(
                finding_id, record_id)),
        }

    def mutate_finding(self, finding_id):
        path = self.run_dir / 'findings' / finding_id / 'finding.json'
        document = json.loads(path.read_text(encoding='utf-8'))
        document['title'] = document['title'] + ' (material changed)'
        path.write_text(
            json.dumps(document, ensure_ascii=False, separators=(',', ':')),
            encoding='utf-8')

    def build_status_run(self):
        self.pair('FIND-001', 'TARGET', 'TARGET')
        self.pair('FIND-002', 'TARGET', 'HARNESS')
        self.pair('FIND-003', 'UNDETERMINED', 'UNDETERMINED')
        self.pair('FIND-004', 'TARGET', 'TARGET')
        self.adjudicate(
            'FIND-004', 'TARGET',
            adjudication_id='ATT-ADJUDICATED-004',
            rationale='Explicit human decision for FIND-004.')
        self.mutate_finding('FIND-004')
        self.record_opinion(
            'FIND-005', 'EXECUTOR', 'TARGET', 'ATT-EXECUTOR-5')

    @staticmethod
    def status_by_id(reply):
        return {
            item['finding_id']: item for item in reply['data']['findings']
        }

    @staticmethod
    def tree_snapshot(root):
        snapshot = {}
        for path in sorted(Path(root).rglob('*')):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[relative] = ('link', os.readlink(path))
            elif path.is_dir():
                snapshot[relative] = ('dir',)
            elif path.is_file():
                snapshot[relative] = (
                    'file', sha256(path.read_bytes()))
            else:
                snapshot[relative] = ('other',)
        return snapshot

    # -- tests ------------------------------------------------------------

    def test_help_lists_the_four_attribution_verbs(self):
        output = io.StringIO()
        code = rtc.main(['attribution', '--help'], stdout=output)
        raw = output.getvalue()
        reply = json.loads(raw)
        self.assertEqual(code, 0, raw)
        self.assertTrue(reply['success'])
        self.assertEqual(
            reply['data']['commands'],
            ['record', 'compare', 'adjudicate', 'status'])
        for verb in ('record', 'compare', 'adjudicate', 'status'):
            self.assertIn(verb, raw)

    def test_common_options_are_accepted_before_the_attribution_action(self):
        reply = self.call(
            'attribution', *self.common(), 'status',
            '--finding', 'FIND-001')
        self.assertEqual(
            [item['finding_id'] for item in reply['data']['findings']],
            ['FIND-001'])
        self.assertEqual(reply['data']['findings'][0]['review_state'],
                         'PENDING')

    def test_record_derives_dependencies_and_compare_status_agree(self):
        executor = self.record_opinion(
            'FIND-001', 'EXECUTOR', 'TARGET', 'ATT-EXECUTOR-1',
            extra={'dependencies': [{
                'id': 'forged-dependency', 'sha256': '0' * 64}]})
        self.assertEqual(
            [self.material_ref('FIND-001')], executor['dependencies'])
        blind = self.record_opinion(
            'FIND-001', 'BLIND', 'TARGET', 'ATT-BLIND-1')
        with mock.patch('builtins.input',
                        side_effect=AssertionError('input must not be used')):
            compared = self.attr(
                'compare', '--finding', 'FIND-001',
                '--executor', executor['id'], '--blind', blind['id'],
                '--id', 'ATT-COMPARE-1', '--actor', 'comparison-host',
                '--created-at', CREATED,
                '--public-difference', 'A public difference.')
            status = self.attr('status', '--finding', 'FIND-001')
        comparison = compared['data']['record']
        self.assertEqual(comparison['kind'], 'COMPARISON')
        self.assertEqual(
            sorted(item['id'] for item in comparison['dependencies']),
            ['ATT-BLIND-1', 'ATT-EXECUTOR-1',
             'findings/FIND-001/finding.json'])
        self.assertEqual(
            comparison['opinions'],
            [{'id': executor['id'], 'sha256': sha256(
                self.stored_record_bytes('FIND-001', executor['id']))},
             {'id': blind['id'], 'sha256': sha256(
                 self.stored_record_bytes('FIND-001', blind['id']))}])
        item = self.status_by_id(status)['FIND-001']
        self.assertEqual(item['review_state'], 'AGREED')
        self.assertEqual(item['current_owner'], 'TARGET')
        self.assertFalse(item['human_pending'])
        self.assertFalse(item['needs_review'])
        self.assertFalse(item['unresolved'])

    def test_compare_defaults_to_a_utc_timestamp(self):
        executor = self.record_opinion(
            'FIND-001', 'EXECUTOR', 'TARGET', 'ATT-EXECUTOR-1')
        blind = self.record_opinion(
            'FIND-001', 'BLIND', 'TARGET', 'ATT-BLIND-1')
        reply = self.attr(
            'compare', '--finding', 'FIND-001',
            '--executor', executor['id'], '--blind', blind['id'],
            '--id', 'ATT-COMPARE-1', '--actor', 'comparison-host')
        created_at = reply['data']['record']['created_at']
        self.assertRegex(
            created_at,
            r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')

    def test_status_classifies_conflicts_unknown_stale_and_pending(self):
        self.build_status_run()
        with mock.patch('builtins.input',
                        side_effect=AssertionError('input must not be used')):
            reply = self.attr('status')
        self.assertEqual(reply['errors'], [])
        data = reply['data']
        items = self.status_by_id(reply)
        self.assertEqual(
            [item['finding_id'] for item in data['findings']],
            ['FIND-001', 'FIND-002', 'FIND-003', 'FIND-004', 'FIND-005'])
        self.assertEqual(items['FIND-001']['review_state'], 'AGREED')
        self.assertEqual(
            items['FIND-002']['review_state'], 'ATTRIBUTION_CONFLICT')
        self.assertTrue(items['FIND-002']['human_pending'])
        self.assertIsNone(items['FIND-002']['current_owner'])
        self.assertEqual(
            items['FIND-003']['review_state'], 'UNDETERMINED')
        self.assertTrue(items['FIND-003']['unresolved'])
        self.assertEqual(items['FIND-004']['review_state'], 'STALE')
        self.assertTrue(items['FIND-004']['needs_review'])
        self.assertIsNone(items['FIND-004']['current_owner'])
        self.assertEqual(items['FIND-005']['review_state'], 'PENDING')
        self.assertTrue(items['FIND-005']['needs_review'])

        self.assertEqual(data['human_pending'], ['FIND-002'])
        self.assertEqual(data['needs_review'], ['FIND-004', 'FIND-005'])
        self.assertEqual(data['unresolved'], ['FIND-003'])
        self.assertEqual(data['counts']['findings'], 5)
        self.assertEqual(data['counts']['human_pending'], 1)
        self.assertEqual(data['counts']['needs_review'], 2)
        self.assertEqual(data['counts']['unresolved'], 1)
        self.assertEqual(data['counts']['errors'], 0)
        self.assertEqual(data['counts']['by_state']['AGREED'], 1)
        self.assertEqual(
            data['counts']['by_state']['ATTRIBUTION_CONFLICT'], 1)
        self.assertEqual(data['counts']['by_state']['UNDETERMINED'], 1)
        self.assertEqual(data['counts']['by_state']['STALE'], 1)
        self.assertEqual(data['counts']['by_state']['PENDING'], 1)
        self.assertEqual(data['counts']['by_state']['ADJUDICATED'], 0)
        self.assertEqual(data['errors'], [])

    def test_status_order_is_invariant_and_can_filter_one_finding(self):
        self.build_status_run()
        first = self.attr('status')
        path = self.run_dir / 'state.json'
        document = json.loads(path.read_text(encoding='utf-8'))
        document['findings'] = dict(
            reversed(list(document['findings'].items())))
        path.write_text(
            json.dumps(document, ensure_ascii=False, separators=(',', ':')),
            encoding='utf-8')
        second = self.attr('status')
        self.assertEqual(first['data'], second['data'])

        single = self.attr('status', '--finding', 'FIND-003')
        self.assertEqual(
            [item['finding_id'] for item in single['data']['findings']],
            ['FIND-003'])
        self.assertEqual(single['data']['human_pending'], [])
        self.assertEqual(single['data']['needs_review'], [])
        self.assertEqual(single['data']['unresolved'], ['FIND-003'])
        self.assertEqual(single['data']['counts']['findings'], 1)
        missing = self.attr(
            'status', '--finding', 'FIND-999', code=3)
        self.assertEqual(
            missing['errors'][0]['code'], 'MISSING_MATERIAL')

    def test_status_repeats_are_read_only(self):
        self.build_status_run()
        before = self.tree_snapshot(self.workspace)
        with mock.patch('builtins.input',
                        side_effect=AssertionError('input must not be used')):
            first = self.attr('status')
            second = self.attr('status')
            single = self.attr('status', '--finding', 'FIND-002')
        self.assertEqual(first['data'], second['data'])
        self.assertEqual(
            [item['finding_id'] for item in single['data']['findings']],
            ['FIND-002'])
        self.assertEqual(self.tree_snapshot(self.workspace), before)

    def test_adjudicate_is_explicit_idempotent_and_clears_conflict(self):
        self.pair('FIND-002', 'TARGET', 'HARNESS')
        draft, record = self.adjudicate(
            'FIND-002', 'TARGET',
            adjudication_id='ATT-ADJ-1',
            rationale='The human reviewer selected the target.',
            forged_dependencies=True)
        self.assertEqual(record['kind'], 'ADJUDICATION')
        self.assertEqual(record['decision'], 'TARGET')
        self.assertIsNone(record['supersedes'])
        dependency_ids = {
            item['id'] for item in record['dependencies']}
        self.assertEqual(dependency_ids, {
            'findings/FIND-002/finding.json',
            'ATT-EXECUTOR-2', 'ATT-BLIND-2', 'ATT-COMPARE-2',
        })
        self.assertNotIn('forged-dependency', dependency_ids)
        self.assertEqual(record['evidence_refs'], draft['evidence_refs'])
        self.assertEqual(record['review_refs'], draft['review_refs'])

        status = self.attr('status', '--finding', 'FIND-002')
        item = self.status_by_id(status)['FIND-002']
        self.assertEqual(item['review_state'], 'ADJUDICATED')
        self.assertEqual(item['current_owner'], 'TARGET')
        self.assertIsNone(item['confidence'])
        self.assertEqual(
            item['public_basis'],
            'The human reviewer selected the target.')
        self.assertFalse(item['human_pending'])
        self.assertFalse(item['needs_review'])
        self.assertFalse(item['unresolved'])

        before = self.tree_snapshot(self.workspace)
        with mock.patch('builtins.input',
                        side_effect=AssertionError('input must not be used')):
            repeated = self.attr(
                'adjudicate', '--finding', 'FIND-002',
                '--file', str(self.root / 'input-ATT-ADJ-1.json'))
        self.assertEqual(repeated['data']['record'], record)
        self.assertEqual(self.tree_snapshot(self.workspace), before)
        adjudications = sorted(
            path.name for path in
            (self.run_dir / 'attribution' / 'FIND-002').glob('*.json')
            if path.name.startswith('ATT-ADJ'))
        self.assertEqual(adjudications, ['ATT-ADJ-1.json'])

    def test_adjudication_supersedes_the_explicit_current_head(self):
        self.pair('FIND-002', 'TARGET', 'HARNESS')
        _, first = self.adjudicate(
            'FIND-002', 'TARGET',
            adjudication_id='ATT-ADJ-1',
            rationale='First explicit human decision.')
        first_bytes = self.stored_record_bytes('FIND-002', first['id'])
        _, second = self.adjudicate(
            'FIND-002', 'HARNESS',
            adjudication_id='ATT-ADJ-2',
            rationale='Second explicit human decision.',
            supersedes=self.adjudication_reference(
                'FIND-002', first['id']))
        self.assertEqual(
            second['supersedes'],
            self.adjudication_reference('FIND-002', first['id']))
        self.assertEqual(
            self.stored_record_bytes('FIND-002', 'ATT-ADJ-1'),
            first_bytes)
        status = self.attr('status', '--finding', 'FIND-002')
        item = self.status_by_id(status)['FIND-002']
        self.assertEqual(item['review_state'], 'ADJUDICATED')
        self.assertEqual(item['current_owner'], 'HARNESS')
        self.assertEqual(item['public_basis'],
                         'Second explicit human decision.')
        self.assertEqual(
            item['adjudication_ref']['id'], 'ATT-ADJ-2')
        self.assertFalse(item['human_pending'])

    def test_corrupt_finding_is_isolated_and_valid_findings_remain(self):
        self.pair('FIND-001', 'TARGET', 'TARGET')
        self.pair('FIND-002', 'TARGET', 'HARNESS')
        corrupt = (self.run_dir / 'attribution' / 'FIND-002'
                   / 'ATT-COMPARE-2.json')
        corrupt.write_bytes(b'{')

        reply = self.attr('status', code=3)
        self.assertFalse(reply['success'])
        self.assertEqual(
            reply['errors'][0]['code'], 'STATE_CONFLICT')
        data = reply['data']
        items = self.status_by_id(reply)
        self.assertIn('FIND-001', items)
        self.assertEqual(items['FIND-001']['review_state'], 'AGREED')
        self.assertNotIn('FIND-002', items)
        self.assertEqual(
            [item['finding_id'] for item in data['findings']],
            ['FIND-001', 'FIND-003', 'FIND-004', 'FIND-005'])
        self.assertEqual(len(data['errors']), 1)
        self.assertEqual(data['errors'][0]['finding_id'], 'FIND-002')
        self.assertEqual(data['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(data['human_pending'], [])
        self.assertEqual(data['counts']['errors'], 1)
        self.assertEqual(data['counts']['findings'], 4)

        valid = self.attr('status', '--finding', 'FIND-001')
        self.assertEqual(valid['errors'], [])
        self.assertEqual(
            [item['finding_id'] for item in valid['data']['findings']],
            ['FIND-001'])

    def test_permission_error_is_isolated_as_io_error_preserving_valid(self):
        self.pair('FIND-001', 'TARGET', 'TARGET')
        self.pair('FIND-002', 'TARGET', 'HARNESS')
        denied = (self.run_dir / 'attribution' / 'FIND-002'
                  / 'ATT-COMPARE-2.json')
        denied.chmod(0)
        self.addCleanup(denied.chmod, 0o600)
        try:
            denied.read_bytes()
        except PermissionError:
            pass
        else:
            self.skipTest('platform does not enforce chmod-000 read denial')

        reply = self.attr('status', code=4)
        self.assertFalse(reply['success'])
        self.assertEqual(reply['errors'], [{
            'code': 'IO_ERROR',
            'message': 'attribution status could not be read',
        }])
        data = reply['data']
        items = self.status_by_id(reply)
        self.assertIn('FIND-001', items)
        self.assertEqual(items['FIND-001']['review_state'], 'AGREED')
        self.assertNotIn('FIND-002', items)
        self.assertEqual(
            [item['finding_id'] for item in data['findings']],
            ['FIND-001', 'FIND-003', 'FIND-004', 'FIND-005'])
        self.assertEqual(data['errors'], [{
            'finding_id': 'FIND-002',
            'code': 'IO_ERROR',
            'message': 'attribution status could not be read',
        }])
        self.assertEqual(data['counts']['findings'], 4)
        self.assertEqual(data['counts']['errors'], 1)
        valid = self.attr('status', '--finding', 'FIND-001')
        self.assertEqual(valid['errors'], [])

    def test_record_rejects_adjudication_and_malformed_or_unbounded_input(self):
        adjudication_like = self.opinion_document(
            'FIND-001', 'ADJUDICATION', 'TARGET', 'NOT-AN-ADJUDICATION')
        path = self.write_json_file('bad-opinion.json', adjudication_like)
        rejected = self.attr(
            'record', '--finding', 'FIND-001', '--file', str(path), code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')

        path = self.root / 'not-json.json'
        path.write_text('{"version": 1, "owner": NaN}', encoding='utf-8')
        rejected = self.attr(
            'record', '--finding', 'FIND-001', '--file', str(path), code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')

        nul_path = str(self.root / 'nul\u0000name.json')
        rejected = self.attr(
            'record', '--finding', 'FIND-001', '--file', nul_path, code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')

        path = self.root / 'too-large.json'
        path.write_text(
            '{"x":"' + ('a' * (1024 * 1024)) + '"}', encoding='utf-8')
        rejected = self.attr(
            'record', '--finding', 'FIND-001', '--file', str(path), code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')

        wrong_finding = self.opinion_document(
            'FIND-002', 'EXECUTOR', 'TARGET', 'WRONG-FINDING')
        path = self.write_json_file('wrong-finding.json', wrong_finding)
        rejected = self.attr(
            'record', '--finding', 'FIND-001', '--file', str(path), code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')

        missing = self.attr(
            'record', '--finding', 'FIND-999', '--file', str(path), code=3)
        self.assertEqual(
            missing['errors'][0]['code'], 'MISSING_MATERIAL')

        self.pair('FIND-002', 'TARGET', 'HARNESS')
        draft = {
            'id': 'ATT-ADJ-WRONG-KIND',
            'actor': 'human-reviewer',
            'created_at': ADJ_CREATED,
            'kind': 'COMPARISON',
            'decision': 'TARGET',
            'rationale': 'Wrong draft kind.',
            'evidence_refs': [self.material_ref('FIND-002')],
            'comparison': 'ATT-COMPARE-2',
            'review_refs': [],
            'supersedes': None,
        }
        path = self.write_json_file('wrong-draft.json', draft)
        rejected = self.attr(
            'adjudicate', '--finding', 'FIND-002',
            '--file', str(path), code=2)
        self.assertEqual(
            rejected['errors'][0]['code'], 'BAD_ARGUMENTS')


if __name__ == '__main__':
    unittest.main()

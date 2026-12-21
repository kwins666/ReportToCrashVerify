"""Contract tests for isolated attribution inputs and frozen attribution records."""

import copy
import hashlib
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from rtc import CommandError

import attribution
import attribution_store
import state


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
RUN_ID = '20261221-101010'
FINDING_ID = 'FIND-001'
SENTINEL = 'PRIVATE_SENTINEL_ATTRIBUTION_STORE'
ACTOR = 'operator-1'
CREATED = '2026-12-21T03:00:00Z'


def canonical(value):
    return state._serialize(value)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical(value))


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def valid_finding(finding_id=FINDING_ID):
    return {
        'id': finding_id,
        'source': 'MARKDOWN',
        'source_ref': 'report.md',
        'origin': 'REPORT',
        'version': 'v1',
        'text': 'The report claims a stack overflow in the parser.',
        'title': 'Parser stack overflow',
        'description': 'A stack overflow is claimed in the parser.',
        'classification': {
            'type': 'memory',
            'cwe': ['CWE-787'],
            'severity': 'high',
        },
        'locations': [{
            'path': 'src/parser.c',
            'role': 'primary',
            'function': 'parse_header',
            'start_line': 10,
            'start_column': 1,
            'end_line': 10,
            'end_column': 20,
            'logical_locations': [],
        }],
        'readiness': 'READY',
        'missing_fields': [],
        'parse_confidence': 'HIGH',
        'supplements': [],
        'rejected_locations': [],
        'ambiguity': [],
    }


def static_evidence(record_id='EV-STATIC', finding_id=FINDING_ID):
    return {
        'id': record_id,
        'finding_id': finding_id,
        'version': 'v1',
        'kind': 'static',
        'provenance': {'kind': 'STATIC_REVIEW', 'source': 'analyst'},
        'refs': ['src/parser.c'],
        'static': {
            'verdict': 'LIKELY_TRUE',
            'confidence': 'MEDIUM',
            'reason': 'The source supports the claim.',
            'supporting': [{
                'id': 'S1',
                'kind': 'FACT',
                'statement': 'The parser copies an unbounded header.',
                'refs': ['src/parser.c'],
                'limitations': [],
            }],
            'counter': [],
            'unknown': [],
        },
    }


def dynamic_evidence(record_id='EV-DYNAMIC', finding_id=FINDING_ID):
    return {
        'id': record_id,
        'finding_id': finding_id,
        'version': 'v1',
        'kind': 'dynamic',
        'provenance': {'kind': 'DYNAMIC_TEST', 'source': 'runner'},
        'refs': ['logs/run.log'],
        'dynamic': {
            'collection_status': 'COMPLETED',
            'process_exit_code': 1,
            'target_status': 'COMPLETED',
            'covered': True,
            'related': True,
            'dynamic_verdict': 'REPRODUCED',
            'evidence_conflict': False,
            'coverage': {
                'level': 'target_covered',
                'refs': ['logs/coverage.json'],
            },
            'log_refs': ['logs/run.log'],
            'duration_ms': 10,
        },
    }


def review_evidence(record_id='EV-REVIEW', finding_id=FINDING_ID):
    return {
        'id': record_id,
        'finding_id': finding_id,
        'version': 'v1',
        'kind': 'independent_review',
        'provenance': {'kind': 'OTHER', 'source': 'reviewer'},
        'refs': ['reports/review.md'],
        'independent_review': {
            'role': 'INDEPENDENT_REVIEWER',
            'identity': 'reviewer-1',
            'reason': SENTINEL + ' independent review conclusion',
            'gaps': [],
            'context_isolation': 'HOST_CONFIRMED',
        },
    }


def limitation_evidence(record_id='EV-LIMIT', finding_id=FINDING_ID):
    return {
        'id': record_id,
        'finding_id': finding_id,
        'version': 'v1',
        'kind': 'limitation',
        'provenance': {'kind': 'OTHER', 'source': 'host'},
        'refs': ['logs/limitation.log'],
        'limitation': {
            'branch': 'dynamic',
            'status': 'FAILED',
            'reason': SENTINEL + ' limitation reason',
            'gaps': [],
        },
    }


def valid_verdict(finding_id=FINDING_ID):
    return {
        'finding_id': finding_id,
        'version': 'v1',
        'verdict': 'LIKELY_TRUE',
        'basis': 'STATIC_ONLY',
        'confidence': 'MEDIUM',
        'evidence_conflict': False,
        'static_verdict': 'LIKELY_TRUE',
        'dynamic_verdict': None,
        'refs': ['evidence/EV-STATIC/record.json'],
    }


class AttributionStoreTest(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    # -- synthetic run helpers ------------------------------------------------

    def new_run(self, name='case', *, with_verdict=True, with_static=True,
                with_dynamic=False):
        workspace = self.tmp / name
        run_dir = workspace / 'runs' / RUN_ID
        run_dir.mkdir(parents=True)
        write_json(run_dir / 'state.json', {
            'version': 4, 'run_id': RUN_ID, 'private_note': SENTINEL,
        })
        finding = valid_finding()
        write_json(run_dir / 'findings' / FINDING_ID / 'finding.json', finding)
        if with_static:
            self.put_evidence(run_dir, static_evidence())
        if with_dynamic:
            self.put_evidence(run_dir, dynamic_evidence())
        if with_verdict:
            write_json(run_dir / 'findings' / FINDING_ID / 'verdict.json',
                       valid_verdict())
        return run_dir

    def put_evidence(self, run_dir, record, *, manifest_extra=None):
        run_dir = Path(run_dir)
        directory = run_dir / 'evidence' / record['id']
        directory.mkdir(parents=True, exist_ok=True)
        raw = canonical(record)
        (directory / 'record.json').write_bytes(raw)
        manifest = {
            'version': 1,
            'record_id': record['id'],
            'finding_id': record['finding_id'],
            'kind': record.get('kind', 'static'),
            'record_version': record['version'],
            'record_ref': 'evidence/{}/record.json'.format(record['id']),
            'record_sha256': sha256(raw),
            'record_size': len(raw),
            'refs': [],
            'fingerprint_mode': 'unbound',
            'fingerprint': None,
        }
        if manifest_extra:
            manifest.update(manifest_extra)
        write_json(directory / 'manifest.json', manifest)
        return directory

    def opinion(self, kind='EXECUTOR', record_id='ATT-EXECUTOR', **extra):
        value = {
            'version': 1,
            'id': record_id,
            'run_id': RUN_ID,
            'finding_id': FINDING_ID,
            'kind': kind,
            'created_at': CREATED,
            'actor': ACTOR,
            'owner': 'TARGET',
            'confidence': 'HIGH',
            'private_reason': SENTINEL + ' private reasoning',
            'public_basis': 'The public basis names a parser write.',
        }
        value.update(extra)
        return value

    def record_opinion(self, run_dir, kind='EXECUTOR',
                       record_id='ATT-EXECUTOR', **extra):
        return attribution_store.record_opinion(
            run_dir, self.opinion(kind, record_id, **extra))

    def assertError(self, code, function, *args, **kwargs):
        with self.assertRaises(CommandError) as caught:
            function(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def record_path(self, run_dir, record_id, finding_id=FINDING_ID):
        return (Path(run_dir) / 'attribution' / finding_id
                / (record_id + '.json'))

    def index_path(self, run_dir, finding_id=FINDING_ID):
        return (Path(run_dir) / 'attribution' / finding_id / 'index.json')

    def index_entries(self, run_dir, finding_id=FINDING_ID):
        document = read_json(self.index_path(run_dir, finding_id))
        return {entry['id']: entry for entry in document['records']}

    def write_index_entries(self, run_dir, entries, finding_id=FINDING_ID):
        if isinstance(entries, dict):
            entries = list(entries.values())
        records = sorted((copy.deepcopy(entry) for entry in entries),
                         key=lambda entry: entry['id'])
        write_json(self.index_path(run_dir, finding_id), {
            'version': 1,
            'records': records,
        })

    def rebuild_index(self, run_dir, finding_id=FINDING_ID):
        finding_dir = Path(run_dir) / 'attribution' / finding_id
        entries = []
        for path in sorted(finding_dir.glob('*.json')):
            if path.name == 'index.json':
                continue
            entries.append({
                'id': path.stem,
                'kind': read_json(path)['kind'],
                'sha256': sha256(path.read_bytes()),
            })
        self.write_index_entries(run_dir, entries, finding_id)

    def material_map(self, run_dir, finding_id=FINDING_ID):
        return {item['id']: item['sha256']
                for item in attribution_store.current_materials(
                    run_dir, finding_id)}

    # -- current_materials ----------------------------------------------------

    def test_current_materials_are_sorted_run_relative_file_digests(self):
        run_dir = self.new_run('materials')
        self.put_evidence(run_dir, dynamic_evidence())
        self.put_evidence(run_dir, review_evidence())
        self.put_evidence(run_dir, limitation_evidence())
        write_json(run_dir / 'reports' / 'summary.json',
                   {'title': SENTINEL, 'body': SENTINEL})
        write_json(run_dir / 'logs' / 'run.log', {'line': SENTINEL})
        write_json(run_dir / 'findings' / FINDING_ID / 'history'
                   / 'verdict-abc.json', {'note': SENTINEL})
        unrelated = valid_finding('FIND-002')
        write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                   unrelated)
        other = static_evidence('EV-OTHER', 'FIND-002')
        self.put_evidence(run_dir, other)

        materials = attribution_store.current_materials(run_dir, FINDING_ID)
        self.assertEqual(sorted(item['id'] for item in materials),
                         [item['id'] for item in materials])
        self.assertEqual([
            'evidence/EV-DYNAMIC/manifest.json',
            'evidence/EV-DYNAMIC/record.json',
            'evidence/EV-LIMIT/manifest.json',
            'evidence/EV-LIMIT/record.json',
            'evidence/EV-REVIEW/manifest.json',
            'evidence/EV-REVIEW/record.json',
            'evidence/EV-STATIC/manifest.json',
            'evidence/EV-STATIC/record.json',
            'findings/FIND-001/finding.json',
            'findings/FIND-001/verdict.json',
        ], [item['id'] for item in materials])
        for item in materials:
            raw = (run_dir / item['id']).read_bytes()
            self.assertEqual({'id', 'sha256'}, set(item))
            self.assertEqual(sha256(raw), item['sha256'])
        self.assertNotIn('findings/FIND-002/finding.json',
                         [item['id'] for item in materials])
        self.assertNotIn('evidence/EV-OTHER/record.json',
                         [item['id'] for item in materials])
        self.assertFalse(any(item['id'].startswith(('reports/', 'logs/',
                                                    'state.json'))
                             for item in materials))
        # The review and limitation archives are material, but not blind
        # evidence.  Only their paths and digests occur in the material map.
        self.assertIn('evidence/EV-REVIEW/record.json',
                      [item['id'] for item in materials])
        self.assertIn('evidence/EV-LIMIT/record.json',
                      [item['id'] for item in materials])

    def test_irrelevant_changes_do_not_change_materials(self):
        run_dir = self.new_run('irrelevant')
        before = attribution_store.current_materials(run_dir, FINDING_ID)
        write_json(run_dir / 'reports' / 'summary.json',
                   {'body': SENTINEL})
        write_json(run_dir / 'findings' / FINDING_ID / 'history'
                   / 'verdict-old.json', {'body': SENTINEL})
        write_json(run_dir / 'logs' / 'other.log', {'body': SENTINEL})
        write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                   valid_finding('FIND-002'))
        self.put_evidence(run_dir, static_evidence('EV-OTHER', 'FIND-002'))
        self.assertEqual(before,
                         attribution_store.current_materials(run_dir,
                                                             FINDING_ID))
        # Deleting the optional current verdict changes the snapshot, but it
        # is not a corrupt material reference.
        (run_dir / 'findings' / FINDING_ID / 'verdict.json').unlink()
        after = attribution_store.current_materials(run_dir, FINDING_ID)
        self.assertNotEqual(before, after)
        self.assertNotIn('findings/FIND-001/verdict.json',
                         [item['id'] for item in after])

    def test_new_or_replaced_relevant_material_changes_the_map(self):
        run_dir = self.new_run('relevant')
        before = self.material_map(run_dir)
        write_json(run_dir / 'findings' / FINDING_ID / 'verdict.json', {
            **valid_verdict(), 'extensions': {'note': SENTINEL},
        })
        after_verdict = self.material_map(run_dir)
        self.assertNotEqual(before, after_verdict)
        self.assertEqual(set(before), set(after_verdict))
        self.assertNotEqual(before['findings/FIND-001/verdict.json'],
                            after_verdict['findings/FIND-001/verdict.json'])
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        after_archive = self.material_map(run_dir)
        self.assertNotEqual(after_verdict, after_archive)
        self.assertIn('evidence/EV-NEW/record.json', after_archive)
        self.assertIn('evidence/EV-NEW/manifest.json', after_archive)
        # Replacing a relevant archive entry changes its digest.
        directory = run_dir / 'evidence' / 'EV-STATIC'
        raw = (directory / 'manifest.json').read_bytes()
        (directory / 'manifest.json').write_bytes(raw + b'\n')
        after_replace = self.material_map(run_dir)
        self.assertNotEqual(after_archive, after_replace)

    def test_missing_or_unsafe_snapshot_files_fail_closed(self):
        cases = [
            ('missing-finding', 'findings/FIND-001/finding.json', None),
            ('missing-record', 'evidence/EV-STATIC/record.json', None),
            ('missing-manifest', 'evidence/EV-STATIC/manifest.json', None),
            ('symlink-finding', 'findings/FIND-001/finding.json', 'link'),
            ('symlink-record', 'evidence/EV-STATIC/record.json', 'link'),
            ('symlink-manifest', 'evidence/EV-STATIC/manifest.json', 'link'),
            ('symlink-verdict', 'findings/FIND-001/verdict.json', 'link'),
        ]
        outside = self.tmp / 'outside.json'
        outside.write_bytes(canonical({'note': SENTINEL}))
        for index, (label, ref, action) in enumerate(cases):
            with self.subTest(case=label):
                run_dir = self.new_run('fail-' + str(index))
                target = run_dir / ref
                target.unlink()
                if action == 'link':
                    target.symlink_to(outside)
                code = ('STATE_CONFLICT' if action == 'link'
                        else 'MISSING_MATERIAL')
                self.assertError(code, attribution_store.current_materials,
                                 run_dir, FINDING_ID)

    def test_symlinked_material_directories_fail_closed(self):
        outside = self.tmp / 'outside'
        outside.mkdir()
        for child in ('findings', 'evidence'):
            with self.subTest(directory=child):
                run_dir = self.new_run('dir-' + child)
                real = self.tmp / ('real-' + child)
                real.mkdir()
                target = run_dir / child
                # Copy the relevant subtree to the outside directory, then
                # replace the run path with a symlink.
                import shutil
                shutil.copytree(target, real / child)
                target.rename(self.tmp / ('saved-' + child))
                target.symlink_to(real / child, target_is_directory=True)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.current_materials,
                                 run_dir, FINDING_ID)

    # -- blind bundle ---------------------------------------------------------

    def test_blind_bundle_is_byte_identical_for_nonobjective_inputs(self):
        first = self.new_run('first', with_dynamic=True)
        second = self.new_run('second', with_dynamic=True)
        # Same objective bytes, different root path and different excluded
        # artifacts: report title/body, history verdict, unrelated finding,
        # executor/blind opinions, state notes, logs and attribution files.
        for run_dir, marker in ((first, 'A'), (second, 'B')):
            write_json(run_dir / 'reports' / 'summary.json', {
                'report_title': marker + SENTINEL, 'body': SENTINEL,
            })
            (run_dir / 'reports' / (marker + SENTINEL + '.md')).write_text(
                marker + SENTINEL, encoding='utf-8')
            write_json(run_dir / 'findings' / FINDING_ID / 'history'
                       / 'verdict-old.json',
                       {'body': marker + SENTINEL, 'verdict': marker})
            write_json(run_dir / 'logs' / 'run.log',
                       {'title': marker + SENTINEL})
            unrelated = valid_finding('FIND-002')
            unrelated['title'] = marker + SENTINEL
            write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                       unrelated)
            self.put_evidence(
                run_dir, static_evidence('EV-OTHER', 'FIND-002'),
                manifest_extra={'note': marker + SENTINEL})
            write_json(run_dir / 'state.json', {
                'version': 4, 'run_id': RUN_ID, 'private_note':
                    marker + SENTINEL,
            })
            self.record_opinion(
                run_dir, 'EXECUTOR', 'ATT-UNRELATED',
                owner=('HARNESS' if marker == 'A' else 'TARGET'),
                private_reason=marker + SENTINEL + ' unrelated reasoning')
            self.record_opinion(
                run_dir, 'EXECUTOR', 'ATT-EXECUTOR',
                owner=('TARGET' if marker == 'A' else 'HARNESS'),
                private_reason=marker + SENTINEL + ' executor reasoning')
            self.record_opinion(
                run_dir, 'BLIND', 'ATT-BLIND',
                owner=('HARNESS' if marker == 'A' else 'TARGET'),
                private_reason=marker + SENTINEL + ' blind reasoning')

        first_bundle = attribution_store.blind_bundle(first, FINDING_ID)
        second_bundle = attribution_store.blind_bundle(second, FINDING_ID)
        first_bytes = attribution_store.blind_bundle_bytes(first, FINDING_ID)
        self.assertEqual(first_bytes,
                         attribution_store.blind_bundle_bytes(second,
                                                              FINDING_ID))
        self.assertEqual(first_bytes, canonical(first_bundle))
        self.assertEqual(first_bundle, second_bundle)
        self.assertNotIn(SENTINEL.encode('utf-8'), first_bytes)
        self.assertEqual(sha256(first_bytes),
                         attribution_store.blind_bundle_sha256(first,
                                                               FINDING_ID))
        self.assertEqual(
            {'version', 'finding_id', 'materials', 'finding', 'evidence'},
            set(first_bundle))
        self.assertEqual(1, first_bundle['version'])
        self.assertEqual(attribution_store.ANONYMOUS_FINDING_ID,
                         first_bundle['finding_id'])
        self.assertEqual(first_bundle['finding_id'],
                         first_bundle['finding']['id'])
        self.assertEqual(
            sorted(item['id'] for item in first_bundle['materials']),
            [item['id'] for item in first_bundle['materials']])
        self.assertEqual(
            ['material-0001', 'material-0002', 'material-0003',
             'material-0004', 'material-0005', 'material-0006'],
            [item['id'] for item in first_bundle['materials']])
        for forbidden in (FINDING_ID, 'EV-STATIC', 'EV-DYNAMIC',
                          'evidence/', 'findings/', 'src/parser.c', RUN_ID):
            self.assertNotIn(forbidden.encode('utf-8'), first_bytes)
        self.assertNotIn(b'original_id', first_bytes)
        # No absolute workspace path appears in the bundle.
        self.assertNotIn(str(self.tmp).encode('utf-8'), first_bytes)

    def test_blind_bundle_uses_only_allowlisted_objective_fields(self):
        run_dir = self.new_run('allowlist', with_dynamic=True)
        finding = valid_finding()
        finding['extensions'] = {'private_note': SENTINEL}
        finding['text'] = SENTINEL + ' report claim'
        finding['original_text'] = SENTINEL + ' original report'
        finding['source_ref'] = SENTINEL + '/report.md'
        finding['classification']['rule_properties'] = {
            'private_note': SENTINEL}
        finding['classification']['result_properties'] = {
            'private_note': SENTINEL}
        finding['classification']['tags'] = [SENTINEL]
        write_json(run_dir / 'findings' / FINDING_ID / 'finding.json',
                   finding)

        static = static_evidence()
        static['extensions'] = {'private_note': SENTINEL}
        static['provenance']['private_note'] = SENTINEL
        static['provenance']['source'] = SENTINEL + ' static source'
        static['static']['extensions'] = {'private_note': SENTINEL}
        static['static']['limitations'] = [SENTINEL]
        static['static']['supporting'][0]['limitations'] = [SENTINEL]
        self.put_evidence(run_dir, static,
                          manifest_extra={'note': SENTINEL})

        dynamic = dynamic_evidence()
        dynamic['extensions'] = {'private_note': SENTINEL}
        dynamic['provenance']['private_note'] = SENTINEL
        dynamic['provenance']['source'] = SENTINEL + ' dynamic source'
        dynamic['dynamic']['extensions'] = {'private_note': SENTINEL}
        dynamic['dynamic']['environment'] = {'private_note': SENTINEL}
        dynamic['dynamic']['configuration'] = {'private_note': SENTINEL}
        dynamic['dynamic']['limitations'] = [SENTINEL]
        dynamic['dynamic']['coverage']['details'] = {
            'private_note': SENTINEL}
        dynamic['dynamic']['private_note'] = SENTINEL
        self.put_evidence(run_dir, dynamic,
                          manifest_extra={'note': SENTINEL})

        verdict = valid_verdict()
        verdict['extensions'] = {'private_note': SENTINEL}
        write_json(run_dir / 'findings' / FINDING_ID / 'verdict.json',
                   verdict)
        (run_dir / 'reports').mkdir()
        (run_dir / 'reports' / 'summary.json').write_bytes(
            canonical({'body': SENTINEL}))
        (run_dir / 'logs').mkdir()
        (run_dir / 'logs' / 'run.log').write_text(SENTINEL, encoding='utf-8')
        write_json(run_dir / 'findings' / FINDING_ID / 'history'
                   / 'verdict-old.json', {'body': SENTINEL})
        self.record_opinion(run_dir, 'EXECUTOR')
        self.record_opinion(run_dir, 'BLIND', 'ATT-BLIND',
                            private_reason=SENTINEL + ' blind private')
        write_json(run_dir / 'attribution' / FINDING_ID / 'ATT-ADJ.json',
                   {'kind': 'ADJUDICATION', 'private_reason': SENTINEL})

        bundle = attribution_store.blind_bundle(run_dir, FINDING_ID)
        raw = attribution_store.blind_bundle_bytes(run_dir, FINDING_ID)
        bundle_record = attribution_store.blind_bundle_record(
            run_dir, FINDING_ID)
        self.assertEqual(bundle, bundle_record['bundle'])
        mapping = bundle_record['mapping']
        self.assertNotIn(SENTINEL.encode('utf-8'), raw)
        self.assertEqual(
            {'id', 'title', 'description', 'classification', 'locations',
             'readiness'}, set(bundle['finding']))
        self.assertNotIn('extensions', bundle['finding'])
        self.assertNotIn('rule_properties',
                         bundle['finding']['classification'])
        self.assertNotIn('result_properties',
                         bundle['finding']['classification'])
        self.assertNotIn('tags', bundle['finding']['classification'])
        evidence = {item['kind']: item for item in bundle['evidence']}
        self.assertEqual({'static', 'dynamic'}, set(evidence))
        self.assertEqual(
            {'id', 'finding_id', 'version', 'kind', 'provenance', 'refs',
             'static'}, set(evidence['static']))
        self.assertEqual({'kind', 'source'},
                         set(evidence['static']['provenance']))
        self.assertEqual(
            {'id', 'finding_id', 'version', 'kind', 'provenance', 'refs',
             'dynamic'}, set(evidence['dynamic']))
        self.assertEqual({'kind', 'source'},
                         set(evidence['dynamic']['provenance']))
        self.assertNotIn('extensions', evidence['static']['static'])
        self.assertNotIn('limitations', evidence['static']['static'])
        self.assertNotIn('extensions', evidence['dynamic']['dynamic'])
        self.assertNotIn('limitations', evidence['dynamic']['dynamic'])
        self.assertNotIn('environment', evidence['dynamic']['dynamic'])
        self.assertNotIn('configuration', evidence['dynamic']['dynamic'])
        self.assertNotIn('details',
                         evidence['dynamic']['dynamic']['coverage'])
        self.assertNotIn('private_note', evidence['dynamic']['dynamic'])
        # Objective content remains present.
        self.assertEqual('Parser stack overflow',
                         bundle['finding']['title'])
        path_token = bundle['finding']['locations'][0]['path']
        self.assertTrue(path_token.startswith('ref-'))
        self.assertEqual('src/parser.c',
                         mapping['references'][path_token])
        static_ref = evidence['static']['refs'][0]
        self.assertEqual('src/parser.c',
                         mapping['references'][static_ref])
        self.assertEqual(
            'S1',
            mapping['entries'][
                evidence['static']['static']['supporting'][0]['id']])
        self.assertEqual(
            SENTINEL + ' static source',
            mapping['sources'][
                evidence['static']['provenance']['source']])
        self.assertEqual('REPRODUCED',
                         evidence['dynamic']['dynamic']['dynamic_verdict'])

    def test_blind_bundle_excludes_review_kind_and_limitation_records(self):
        run_dir = self.new_run('review-exclusion')
        self.put_evidence(run_dir, review_evidence())
        self.put_evidence(run_dir, limitation_evidence())
        record = attribution_store.blind_bundle_record(run_dir, FINDING_ID)
        bundle = record['bundle']
        mapping = record['mapping']
        self.assertEqual(['static'],
                         [item['kind'] for item in bundle['evidence']])
        self.assertNotIn('EV-REVIEW',
                         [item['id'] for item in bundle['evidence']])
        self.assertNotIn('EV-LIMIT',
                         [item['id'] for item in bundle['evidence']])
        # They remain material references without their content.
        original_materials = {
            item['original_id'] for item in mapping['materials'].values()
        }
        self.assertIn('evidence/EV-REVIEW/record.json', original_materials)
        self.assertIn('evidence/EV-LIMIT/record.json', original_materials)
        raw = attribution_store.blind_bundle_bytes(run_dir, FINDING_ID)
        self.assertNotIn(SENTINEL.encode('utf-8'), raw)
        for forbidden in ('EV-REVIEW', 'EV-LIMIT', 'evidence/'):
            self.assertNotIn(forbidden.encode('utf-8'), raw)

    def test_blind_bundle_infers_omitted_kind_for_static_and_dynamic(self):
        run_dir = self.new_run('omitted-kind', with_static=False)
        static = static_evidence('EV-STATIC-OMIT')
        static.pop('kind')
        self.put_evidence(run_dir, static)
        dynamic = dynamic_evidence('EV-DYNAMIC-OMIT')
        dynamic.pop('kind')
        self.put_evidence(run_dir, dynamic)
        record = attribution_store.blind_bundle_record(run_dir, FINDING_ID)
        bundle = record['bundle']
        mapping = record['mapping']
        evidence = {item['kind']: item for item in bundle['evidence']}
        self.assertEqual({'static', 'dynamic'}, set(evidence))
        self.assertIn('static', evidence['static'])
        self.assertNotIn('dynamic', evidence['static'])
        self.assertIn('dynamic', evidence['dynamic'])
        self.assertNotIn('static', evidence['dynamic'])
        for kind in ('static', 'dynamic'):
            with self.subTest(projected_kind=kind):
                self.assertEqual(kind, evidence[kind]['kind'])
        # The original source records remain unchanged and kind-less.
        for record_id in ('EV-STATIC-OMIT', 'EV-DYNAMIC-OMIT'):
            original = read_json(
                run_dir / 'evidence' / record_id / 'record.json')
            self.assertNotIn('kind', original)
        # The mapping tokens correspond to the inferred branch records.
        self.assertEqual(
            {'EV-STATIC-OMIT', 'EV-DYNAMIC-OMIT'},
            {item['original_id'] for item in mapping['evidence'].values()})
        for token, item in mapping['evidence'].items():
            with self.subTest(mapping_token=token):
                original = item['original_id']
                raw = (run_dir / 'evidence' / original
                       / 'record.json').read_bytes()
                material = mapping['materials'][item['material_id']]
                self.assertEqual('evidence/{}/record.json'.format(original),
                                 material['original_id'])
                self.assertEqual(sha256(raw), material['sha256'])
                self.assertEqual(sha256(raw), item['record_sha256'])
        self.assertEqual(
            'src/parser.c',
            mapping['references'][evidence['static']['refs'][0]])
        self.assertEqual(
            'S1',
            mapping['entries'][
                evidence['static']['static']['supporting'][0]['id']])
        self.assertEqual(
            'logs/run.log',
            mapping['references'][evidence['dynamic']['refs'][0]])
        self.assertEqual(
            'analyst', mapping['sources'][
                evidence['static']['provenance']['source']])
        self.assertEqual(
            'runner', mapping['sources'][
                evidence['dynamic']['provenance']['source']])

    def test_blind_bundle_rejects_ambiguous_or_combined_kind_variants(self):
        for label in ('ambiguous', 'combined', 'mismatched', 'review-only'):
            with self.subTest(case=label):
                run_dir = self.new_run('kind-' + label, with_static=False)
                if label == 'ambiguous':
                    record = static_evidence('EV-AMBIGUOUS')
                    record.pop('kind')
                    record['dynamic'] = dynamic_evidence()['dynamic']
                elif label == 'combined':
                    record = static_evidence('EV-COMBINED')
                    record['dynamic'] = dynamic_evidence()['dynamic']
                elif label == 'mismatched':
                    record = dynamic_evidence('EV-MISMATCHED')
                    record['kind'] = 'static'
                else:
                    record = review_evidence('EV-REVIEW-OMITTED')
                    record.pop('kind')
                self.put_evidence(run_dir, record)
                self.assertError(
                    'STATE_CONFLICT', attribution_store.blind_bundle,
                    run_dir, FINDING_ID)

    def test_blind_bundle_fails_closed_on_corrupt_relevant_evidence(self):
        run_dir = self.new_run('bad-evidence')
        directory = run_dir / 'evidence' / 'EV-STATIC'
        (directory / 'record.json').write_text('{not json', encoding='utf-8')
        self.assertError('STATE_CONFLICT', attribution_store.blind_bundle,
                         run_dir, FINDING_ID)

    # -- opinion records ------------------------------------------------------

    def test_record_opinion_recomputes_dependencies_and_ignores_caller_scope(
            self):
        run_dir = self.new_run('opinion')
        expected = attribution_store.current_materials(run_dir, FINDING_ID)
        payload = self.opinion(
            'EXECUTOR', 'ATT-EXECUTOR',
            dependencies=[{'id': 'forged-narrow/dep', 'sha256': 'c' * 64}])
        original = copy.deepcopy(payload)
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual(original, payload)
        self.assertEqual(expected, stored['dependencies'])
        self.assertNotIn('forged-narrow/dep',
                         [item['id'] for item in stored['dependencies']])
        path = self.record_path(run_dir, 'ATT-EXECUTOR')
        self.assertEqual(canonical(stored), path.read_bytes())
        self.assertEqual(stored,
                         attribution_store.load_record(run_dir, FINDING_ID,
                                                       'ATT-EXECUTOR'))

    def test_record_opinion_fills_missing_dependencies_and_blind_kind(self):
        run_dir = self.new_run('blind')
        payload = self.opinion('BLIND', 'ATT-BLIND')
        del payload['kind']
        payload.pop('dependencies', None)
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual('BLIND', stored['kind'])
        self.assertEqual(attribution_store.current_materials(run_dir,
                                                             FINDING_ID),
                         stored['dependencies'])
        self.assertTrue(self.record_path(run_dir, 'ATT-BLIND').is_file())

    def test_record_opinion_rejects_bad_kind_state_and_unknown_fields(self):
        run_dir = self.new_run('reject')
        forged = [
            self.opinion('COMPARISON', 'ATT-CMP', owner='TARGET'),
            self.opinion('ADJUDICATION', 'ATT-ADJ'),
            self.opinion('REVIEW', 'ATT-REV'),
            self.opinion('EXECUTOR', 'ATT-STATE', status='AGREED'),
            self.opinion('EXECUTOR', 'ATT-FIELD', unexpected='field'),
            self.opinion('EXECUTOR', 'ATT-OWNER', owner='PENDING'),
            self.opinion('EXECUTOR', 'ATT-CONF', confidence='CERTAIN'),
            self.opinion('EXECUTOR', 'ATT-EMPTY', private_reason=''),
        ]
        for index, payload in enumerate(forged):
            with self.subTest(kind=payload.get('kind'), index=index):
                self.assertError('BAD_ARGUMENTS',
                                 attribution_store.record_opinion,
                                 run_dir, payload)
                self.assertEqual([], list((run_dir / 'attribution')
                                          .glob('**/*.json')))
        # The host also rejects an opinion claiming another run.
        other = self.opinion('EXECUTOR', 'ATT-OTHER-RUN',
                             run_id='20261222-101010')
        self.assertError('BAD_ARGUMENTS', attribution_store.record_opinion,
                         run_dir, other)
        self.assertEqual([], list((run_dir / 'attribution')
                                  .glob('**/*.json')))

    def test_record_opinion_rejects_unsafe_record_ids(self):
        run_dir = self.new_run('unsafe-id')
        for index, bad_id in enumerate([
            '../escape', '..', 'a/b', '/absolute', '.hidden', '',
            'a' * 129, 'a\\b', 'a\x00b', 'a b',
        ]):
            with self.subTest(record_id=bad_id):
                payload = self.opinion('EXECUTOR', bad_id)
                self.assertError('BAD_ARGUMENTS',
                                 attribution_store.record_opinion,
                                 run_dir, payload)
        self.assertFalse((self.tmp / 'escape.json').exists())
        self.assertFalse((run_dir / 'attribution').exists())

    def test_record_opinion_is_idempotent_and_conflicts_on_same_id(self):
        run_dir = self.new_run('idempotent')
        payload = self.opinion()
        first = attribution_store.record_opinion(run_dir, payload)
        path = self.record_path(run_dir, 'ATT-EXECUTOR')
        before = path.read_bytes()
        again = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual(first, again)
        self.assertEqual(before, path.read_bytes())
        changed = dict(payload)
        changed['owner'] = 'HARNESS'
        self.assertError('STATE_CONFLICT',
                         attribution_store.record_opinion, run_dir, changed)
        self.assertEqual(before, path.read_bytes())
        # A different kind cannot reuse the same run/finding record id.
        self.assertError('STATE_CONFLICT',
                         attribution_store.record_opinion, run_dir,
                         self.opinion('BLIND'))
        self.assertEqual(before, path.read_bytes())

    def test_record_opinion_retry_after_material_change_conflicts(self):
        run_dir = self.new_run('frozen')
        payload = self.opinion()
        stored = attribution_store.record_opinion(run_dir, payload)
        path = self.record_path(run_dir, 'ATT-EXECUTOR')
        before = path.read_bytes()
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        self.assertNotEqual(stored['dependencies'],
                            attribution_store.current_materials(run_dir,
                                                                FINDING_ID))
        self.assertError('STATE_CONFLICT',
                         attribution_store.record_opinion, run_dir, payload)
        self.assertEqual(before, path.read_bytes())
        self.assertEqual(stored,
                         attribution_store.load_record(run_dir, FINDING_ID,
                                                       'ATT-EXECUTOR'))

    def test_locks_are_acquired_only_for_writes(self):
        run_dir = self.new_run('locks')
        original_lock = attribution_store.run_store.workspace_lock
        calls = []

        def tracking_lock(root):
            calls.append(Path(root))
            return original_lock(root)

        with mock.patch.object(attribution_store.run_store, 'workspace_lock',
                               tracking_lock):
            attribution_store.current_materials(run_dir, FINDING_ID)
            attribution_store.blind_bundle(run_dir, FINDING_ID)
            self.assertEqual([], calls)
            stored = attribution_store.record_opinion(
                run_dir, self.opinion())
            self.assertEqual(1, len(calls))
            attribution_store.load_record(run_dir, FINDING_ID, stored['id'])
            bundle = attribution_store.blind_bundle(run_dir, FINDING_ID)
            self.assertEqual(1, len(calls))
            blind = attribution_store.record_opinion(
                run_dir, self.opinion('BLIND', 'ATT-BLIND'))
            self.assertEqual(2, len(calls))
            attribution_store.create_comparison(
                run_dir, FINDING_ID, stored['id'], blind['id'],
                record_id='ATT-CMP', actor='host', created_at=CREATED)
            self.assertEqual(3, len(calls))
            # Lock-held helpers are available to a caller that already owns
            # the workspace lock and do not re-acquire it.
            with original_lock(run_dir.parent.parent):
                held = attribution_store.record_opinion_locked(
                    run_dir, self.opinion('EXECUTOR', 'ATT-HELD'))
                self.assertEqual('ATT-HELD', held['id'])
                held_cmp = attribution_store.create_comparison_locked(
                    run_dir, FINDING_ID, 'ATT-HELD', blind['id'],
                    record_id='ATT-HELD-CMP', actor='host',
                    created_at=CREATED)
                self.assertEqual('ATT-HELD-CMP', held_cmp['id'])
            self.assertEqual(3, len(calls))
            self.assertIsInstance(bundle, dict)

    # -- interrupted publishing and concurrency -------------------------------

    def test_interrupted_publish_leaves_no_partial_record_and_retry_works(self):
        run_dir = self.new_run('interrupted')
        payload = self.opinion()
        with mock.patch.object(attribution_store.os, 'link',
                               side_effect=OSError('synthetic link failure')):
            with self.assertRaises(OSError):
                attribution_store.record_opinion(run_dir, payload)
        target = self.record_path(run_dir, 'ATT-EXECUTOR')
        self.assertFalse(target.exists())
        finding_dir = target.parent
        self.assertEqual([], list(finding_dir.iterdir()))
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual(payload['id'], stored['id'])
        self.assertTrue(target.is_file())

    def test_failure_after_link_is_recovered_by_identical_retry(self):
        run_dir = self.new_run('after-link')
        first = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-FIRST'))
        payload = self.opinion('EXECUTOR', 'ATT-SECOND')
        with mock.patch.object(attribution_store, '_fsync_directory',
                               side_effect=OSError('synthetic fsync failure')):
            with self.assertRaises(OSError):
                attribution_store.record_opinion(run_dir, payload)
        target = self.record_path(run_dir, 'ATT-SECOND')
        self.assertTrue(target.is_file())
        self.assertEqual(sorted([first['id'] + '.json', target.name,
                                 attribution_store.INDEX_FILENAME]),
                         sorted(path.name for path in target.parent.iterdir()
                                if path.name.startswith('.') is False))
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual('ATT-SECOND', stored['id'])
        self.assertTrue(first)
        self.assertEqual(canonical(stored), target.read_bytes())

    def _run_threads(self, function, payloads):
        barrier = threading.Barrier(len(payloads))

        def worker(payload):
            barrier.wait(timeout=10)
            try:
                return ('ok', function(payload))
            except CommandError as error:
                return ('error', error.code)

        with ThreadPoolExecutor(max_workers=len(payloads)) as pool:
            return list(pool.map(worker, payloads))

    def test_concurrent_distinct_record_saves_both_persist(self):
        run_dir = self.new_run('parallel-distinct')
        payloads = [self.opinion('EXECUTOR', 'ATT-ONE'),
                    self.opinion('EXECUTOR', 'ATT-TWO')]
        results = self._run_threads(
            lambda payload: attribution_store.record_opinion(run_dir,
                                                              payload),
            payloads)
        self.assertEqual(['ok', 'ok'], [item[0] for item in results])
        for payload in payloads:
            stored = attribution_store.load_record(
                run_dir, FINDING_ID, payload['id'])
            self.assertEqual(payload['id'], stored['id'])
        self.assertEqual(
            [],
            [path.name for path in self.record_path(
                run_dir, 'ATT-ONE').parent.iterdir()
             if path.name.startswith('.')])

    def test_concurrent_identical_saves_are_idempotent(self):
        run_dir = self.new_run('parallel-identical')
        payload = self.opinion()
        results = self._run_threads(
            lambda item: attribution_store.record_opinion(run_dir, item),
            [payload, copy.deepcopy(payload)])
        self.assertEqual(['ok', 'ok'], [item[0] for item in results])
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(
            {'ATT-EXECUTOR.json', attribution_store.INDEX_FILENAME},
            {path.name for path in self.record_path(
                run_dir, 'ATT-EXECUTOR').parent.iterdir()})

    def test_concurrent_conflicting_saves_have_exactly_one_winner(self):
        run_dir = self.new_run('parallel-conflict')
        first = self.opinion('EXECUTOR', 'ATT-SAME', owner='TARGET')
        second = self.opinion('EXECUTOR', 'ATT-SAME', owner='HARNESS')
        results = self._run_threads(
            lambda payload: attribution_store.record_opinion(run_dir,
                                                              payload),
            [first, second])
        successes = [item[1] for item in results if item[0] == 'ok']
        failures = [item[1] for item in results if item[0] == 'error']
        self.assertEqual(1, len(successes))
        self.assertEqual(['STATE_CONFLICT'], failures)
        stored = attribution_store.load_record(run_dir, FINDING_ID,
                                               'ATT-SAME')
        self.assertEqual(successes[0], stored)
        self.assertEqual(canonical(stored),
                         self.record_path(run_dir, 'ATT-SAME').read_bytes())
        self.assertEqual(
            {'ATT-SAME.json', attribution_store.INDEX_FILENAME},
            {path.name for path in self.record_path(
                run_dir, 'ATT-SAME').parent.iterdir()})

    # -- comparisons ----------------------------------------------------------

    def _two_opinions(self, run_dir, executor_extra=None, blind_extra=None):
        executor = self.opinion('EXECUTOR', 'ATT-EXECUTOR', owner='TARGET',
                                confidence='HIGH',
                                public_basis='executor public basis')
        blind = self.opinion('BLIND', 'ATT-BLIND', owner='HARNESS',
                             confidence='MEDIUM',
                             public_basis='blind public basis')
        executor.update(executor_extra or {})
        blind.update(blind_extra or {})
        return (attribution_store.record_opinion(run_dir, executor),
                attribution_store.record_opinion(run_dir, blind))

    def test_comparison_records_refs_dependencies_and_derived_disagreement(self):
        run_dir = self.new_run('comparison')
        executor, blind = self._two_opinions(run_dir)
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED,
            public_difference='The owners differ.')
        expected_executor = {
            'id': executor['id'],
            'sha256': sha256(self.record_path(
                run_dir, executor['id']).read_bytes()),
        }
        expected_blind = {
            'id': blind['id'],
            'sha256': sha256(self.record_path(
                run_dir, blind['id']).read_bytes()),
        }
        self.assertEqual([expected_executor, expected_blind],
                         comparison['opinions'])
        combined = attribution_store.current_materials(
            run_dir, FINDING_ID) + [expected_executor, expected_blind]
        self.assertEqual(sorted(combined, key=lambda item: item['id']),
                         comparison['dependencies'])
        self.assertEqual(
            {'fields': ['owner', 'confidence', 'public_basis']},
            comparison['disagreement'])
        self.assertEqual(
            ['owner', 'confidence', 'public_basis'],
            attribution.disagreement_fields(executor, blind))
        self.assertEqual('ATTRIBUTION_CONFLICT',
                         attribution.compare(executor['owner'],
                                             blind['owner']))
        self.assertEqual('The owners differ.',
                         comparison['public_difference'])
        self.assertEqual(1, comparison['version'])
        self.assertEqual('COMPARISON', comparison['kind'])
        self.assertEqual(RUN_ID, comparison['run_id'])
        self.assertEqual(FINDING_ID, comparison['finding_id'])
        self.assertEqual('host', comparison['actor'])
        self.assertEqual(CREATED, comparison['created_at'])
        self.assertNotIn('status', comparison)
        self.assertNotIn('state', comparison)
        self.assertEqual(
            canonical(comparison),
            self.record_path(run_dir, 'ATT-COMPARE').read_bytes())
        self.assertEqual(comparison,
                         attribution_store.load_record(
                             run_dir, FINDING_ID, 'ATT-COMPARE'))

    def test_comparison_agreement_omits_absent_public_fields(self):
        run_dir = self.new_run('agreement')
        executor = self.opinion('EXECUTOR', 'ATT-EXECUTOR', owner='UNDETERMINED',
                                confidence='LOW')
        blind = self.opinion('BLIND', 'ATT-BLIND', owner='UNDETERMINED',
                             confidence='LOW')
        for value in (executor, blind):
            del value['public_basis']
        executor = attribution_store.record_opinion(run_dir, executor)
        blind = attribution_store.record_opinion(run_dir, blind)
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self.assertEqual({'fields': []}, comparison['disagreement'])
        self.assertNotIn('public_difference', comparison)
        self.assertEqual('UNDETERMINED',
                         attribution.compare(executor['owner'],
                                             blind['owner']))

    def test_disagreement_fields_are_pure_and_ignore_private_reason(self):
        left = {'owner': 'TARGET', 'confidence': 'HIGH',
                'public_basis': 'left', 'private_reason': 'one'}
        right = {'owner': 'TARGET', 'confidence': 'HIGH',
                 'public_basis': 'left', 'private_reason': 'two'}
        self.assertEqual([], attribution.disagreement_fields(left, right))
        right['owner'] = 'HARNESS'
        self.assertEqual(['owner'], attribution.disagreement_fields(left, right))
        right['confidence'] = 'LOW'
        right['public_basis'] = 'right'
        self.assertEqual(['owner', 'confidence', 'public_basis'],
                         attribution.disagreement_fields(left, right))
        self.assertEqual(['public_basis'],
                         attribution.disagreement_fields({}, {'public_basis':
                                                              'right'}))

    def test_comparison_rejects_premature_self_and_wrong_role_inputs(self):
        run_dir = self.new_run('roles')
        executor = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR'))
        self.assertError(
            'MISSING_MATERIAL', attribution_store.create_comparison,
            run_dir, FINDING_ID, 'ATT-EXECUTOR', 'ATT-BLIND',
            record_id='ATT-CMP', actor='host', created_at=CREATED)
        self.assertFalse(self.record_path(run_dir, 'ATT-CMP').exists())
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.create_comparison,
            run_dir, FINDING_ID, 'ATT-EXECUTOR', 'ATT-EXECUTOR',
            record_id='ATT-CMP', actor='host', created_at=CREATED)
        second_executor = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR-2'))
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.create_comparison,
            run_dir, FINDING_ID, executor['id'], second_executor['id'],
            record_id='ATT-CMP', actor='host', created_at=CREATED)
        blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND'))
        another_blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND-2'))
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.create_comparison,
            run_dir, FINDING_ID, blind['id'], another_blind['id'],
            record_id='ATT-CMP', actor='host', created_at=CREATED)
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.create_comparison,
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-CMP', actor='host', created_at=CREATED,
            public_difference='')
        self.assertFalse(self.record_path(run_dir, 'ATT-CMP').exists())

    def test_comparison_is_idempotent_and_conflicts_on_changed_record(self):
        run_dir = self.new_run('comparison-idempotent')
        executor, blind = self._two_opinions(run_dir)
        arguments = dict(record_id='ATT-COMPARE', actor='host',
                         created_at=CREATED)
        first = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'], **arguments)
        path = self.record_path(run_dir, 'ATT-COMPARE')
        before = path.read_bytes()
        again = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'], **arguments)
        self.assertEqual(first, again)
        self.assertEqual(before, path.read_bytes())
        self.assertError(
            'STATE_CONFLICT', attribution_store.create_comparison,
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='someone-else', created_at=CREATED)
        self.assertEqual(before, path.read_bytes())
        # A frozen opinion cannot be rewritten after comparison either.
        self.assertError(
            'STATE_CONFLICT', attribution_store.record_opinion, run_dir,
            self.opinion('EXECUTOR', 'ATT-EXECUTOR', owner='ENVIRONMENT'))
        self.assertEqual(
            first['opinions'][0]['sha256'],
            sha256(self.record_path(run_dir, 'ATT-EXECUTOR').read_bytes()))

    def test_comparison_is_stale_after_relevant_materials_change(self):
        for label in ('new-evidence', 'verdict-changed', 'verdict-removed'):
            with self.subTest(change=label):
                run_dir = self.new_run('stale-' + label)
                executor, blind = self._two_opinions(run_dir)
                if label == 'new-evidence':
                    self.put_evidence(run_dir, static_evidence('EV-NEW'))
                elif label == 'verdict-changed':
                    write_json(run_dir / 'findings' / FINDING_ID
                               / 'verdict.json', {
                                   **valid_verdict(),
                                   'extensions': {'note': SENTINEL},
                               })
                else:
                    (run_dir / 'findings' / FINDING_ID
                     / 'verdict.json').unlink()
                self.assertNotEqual(
                    executor['dependencies'],
                    attribution_store.current_materials(run_dir, FINDING_ID))
                self.assertError(
                    'STATE_CONFLICT', attribution_store.create_comparison,
                    run_dir, FINDING_ID, executor['id'], blind['id'],
                    record_id='ATT-COMPARE', actor='host',
                    created_at=CREATED)
                self.assertFalse(self.record_path(run_dir,
                                                  'ATT-COMPARE').exists())

    def test_comparison_remains_fresh_after_irrelevant_changes(self):
        run_dir = self.new_run('comparison-irrelevant')
        executor, blind = self._two_opinions(run_dir)
        write_json(run_dir / 'reports' / 'summary.json',
                   {'title': SENTINEL})
        write_json(run_dir / 'findings' / FINDING_ID / 'history'
                   / 'verdict-old.json', {'body': SENTINEL})
        write_json(run_dir / 'logs' / 'run.log', {'body': SENTINEL})
        write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                   valid_finding('FIND-002'))
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self.assertEqual('COMPARISON', comparison['kind'])

    def test_existing_comparison_retry_fails_closed_once_materials_change(self):
        run_dir = self.new_run('existing-stale')
        executor, blind = self._two_opinions(run_dir)
        first = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        path = self.record_path(run_dir, 'ATT-COMPARE')
        before = path.read_bytes()
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        self.assertError(
            'STATE_CONFLICT', attribution_store.create_comparison,
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self.assertError(
            'STATE_CONFLICT', attribution_store.create_comparison,
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE-NEW', actor='host', created_at=CREATED)
        self.assertEqual(before, path.read_bytes())
        self.assertEqual(
            first,
            attribution_store.load_record(run_dir, FINDING_ID,
                                          'ATT-COMPARE'))

    # -- loads, digests, and path safety --------------------------------------

    def test_load_record_reports_missing_and_rejects_invalid_or_cross_run(self):
        run_dir = self.new_run('load')
        self.assertError('MISSING_MATERIAL', attribution_store.load_record,
                         run_dir, FINDING_ID, 'ATT-MISSING')
        self.assertError('BAD_ARGUMENTS', attribution_store.load_record,
                         run_dir, FINDING_ID, '../escape')
        self.assertError('BAD_ARGUMENTS', attribution_store.load_record,
                         run_dir, '../FIND-001', 'ATT-EXECUTOR')
        stored = attribution_store.record_opinion(run_dir, self.opinion())
        path = self.record_path(run_dir, stored['id'])
        # A record naming another run is rejected even if it is schema-valid.
        path.write_bytes(canonical({**stored, 'run_id': '20261222-101010'}))
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])
        # A record naming another finding is rejected.
        path.write_bytes(canonical({**stored, 'finding_id': 'FIND-002'}))
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])
        # Invalid JSON and schema-invalid stored records are conflicts.
        path.write_text('{broken', encoding='utf-8')
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])
        path.write_bytes(canonical({**stored, 'status': 'AGREED'}))
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])

    def test_host_rejects_duplicate_dependency_ids_despite_schema(self):
        run_dir = self.new_run('duplicate-deps')
        stored = attribution_store.record_opinion(run_dir, self.opinion())
        path = self.record_path(run_dir, stored['id'])
        first = {'id': 'same-id', 'sha256': 'a' * 64}
        second = {'id': 'same-id', 'sha256': 'b' * 64}
        candidate = {**stored, 'dependencies': [first, second]}
        path.write_bytes(canonical(candidate))
        # The JSON schema's uniqueItems accepts the differing pairs.
        from jsonschema import Draft202012Validator
        schema = json.loads((ROOT / 'skills' / 'report-to-crash-verify'
                             / 'schemas' / 'attribution.schema.json')
                            .read_text(encoding='utf-8'))
        self.assertEqual([], list(Draft202012Validator(schema).iter_errors(
            candidate)))
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])

    def test_host_rejects_duplicate_comparison_opinion_ids(self):
        run_dir = self.new_run('duplicate-opinions')
        executor, blind = self._two_opinions(run_dir)
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        path = self.record_path(run_dir, 'ATT-COMPARE')
        candidate = copy.deepcopy(comparison)
        candidate['opinions'] = [
            {'id': executor['id'], 'sha256': 'a' * 64},
            {'id': executor['id'], 'sha256': 'b' * 64},
        ]
        path.write_bytes(canonical(candidate))
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, 'ATT-COMPARE')

    def test_stored_record_symlinks_are_rejected_on_read_and_write(self):
        outside = self.tmp / 'outside-record.json'
        outside.write_bytes(canonical(self.opinion()))
        for target_kind in ('attribution-dir', 'finding-dir', 'record-file'):
            with self.subTest(kind=target_kind):
                run_dir = self.new_run('symlink-' + target_kind)
                stored = attribution_store.record_opinion(
                    run_dir, self.opinion('EXECUTOR', 'ATT-SAFE'))
                record_id = 'ATT-EXECUTOR'
                finding_dir = run_dir / 'attribution' / FINDING_ID
                target = self.record_path(run_dir, record_id)
                if target_kind == 'record-file':
                    target.symlink_to(outside)
                elif target_kind == 'finding-dir':
                    saved = self.tmp / ('saved-finding-' + target_kind)
                    finding_dir.rename(saved)
                    finding_dir.symlink_to(saved, target_is_directory=True)
                else:
                    saved = self.tmp / ('saved-attr-' + target_kind)
                    (run_dir / 'attribution').rename(saved)
                    (run_dir / 'attribution').symlink_to(
                        saved, target_is_directory=True)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.load_record,
                                 run_dir, FINDING_ID, record_id)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.record_opinion, run_dir,
                                 self.opinion('EXECUTOR', 'ATT-NEW'))
                self.assertFalse(self.record_path(run_dir, 'ATT-NEW').exists())
                self.assertTrue(stored)

    def test_loading_a_missing_attribution_directory_is_a_missing_material(self):
        run_dir = self.new_run('no-attribution')
        self.assertError('MISSING_MATERIAL', attribution_store.load_record,
                         run_dir, FINDING_ID, 'ATT-NONE')

    def test_blind_bundle_and_material_map_never_include_run_identity(self):
        run_dir = self.new_run('identity')
        bundle = attribution_store.blind_bundle(run_dir, FINDING_ID)
        self.assertNotIn('run_id', bundle)
        raw = attribution_store.blind_bundle_bytes(run_dir, FINDING_ID)
        self.assertNotIn(RUN_ID.encode('utf-8'), raw)
        self.assertNotIn(str(self.tmp).encode('utf-8'), raw)

    def test_blind_bundle_anonymizes_identifiers_and_exposes_host_mapping(self):
        run_dir = self.new_run('anonymous-ids', with_dynamic=True)
        record = attribution_store.blind_bundle_record(run_dir, FINDING_ID)
        bundle = record['bundle']
        mapping = record['mapping']
        self.assertEqual(
            bundle, attribution_store.blind_bundle(run_dir, FINDING_ID))
        self.assertEqual(
            mapping, attribution_store.blind_mapping(run_dir, FINDING_ID))
        raw = attribution_store.blind_bundle_bytes(run_dir, FINDING_ID)
        self.assertEqual(canonical(bundle), raw)
        self.assertNotIn(b'"mapping"', raw)
        for forbidden in (
                FINDING_ID, 'EV-STATIC', 'EV-DYNAMIC', 'evidence/',
                'findings/', 'src/parser.c', 'logs/run.log', RUN_ID,
                str(self.tmp)):
            self.assertNotIn(forbidden.encode('utf-8'), raw)
        self.assertEqual(attribution_store.ANONYMOUS_FINDING_ID,
                         bundle['finding_id'])
        self.assertEqual(bundle['finding_id'], bundle['finding']['id'])
        self.assertEqual(
            ['material-{:04d}'.format(index) for index in range(1, 7)],
            [item['id'] for item in bundle['materials']])
        self.assertEqual(
            sorted(item['id'] for item in bundle['materials']),
            [item['id'] for item in bundle['materials']])
        self.assertEqual(
            {item['original_id'] for item in mapping['materials'].values()},
            {item['id'] for item in attribution_store.current_materials(
                run_dir, FINDING_ID)})
        self.assertEqual(
            {'EV-STATIC', 'EV-DYNAMIC'},
            {item['original_id'] for item in mapping['evidence'].values()})
        self.assertEqual(
            ['evidence-0001', 'evidence-0002'],
            [item['id'] for item in bundle['evidence']])
        for item in bundle['evidence']:
            self.assertEqual(bundle['finding_id'], item['finding_id'])
            self.assertTrue(item['id'].startswith('evidence-'))
        self.assertEqual(
            'src/parser.c',
            mapping['references'][
                bundle['finding']['locations'][0]['path']])
        static_item = next(
            item for item in bundle['evidence'] if item['kind'] == 'static')
        self.assertEqual(
            'S1',
            mapping['entries'][
                static_item['static']['supporting'][0]['id']])
        self.assertEqual(
            'analyst', mapping['sources'][
                static_item['provenance']['source']])
        self.assertIn(FINDING_ID, canonical(mapping).decode('utf-8'))

    def test_blind_bundle_validates_canonical_schemas_before_projection(self):
        invalid_finding = valid_finding()
        invalid_finding['readiness'] = 'NOT_A_READINESS'
        for label in ('finding', 'evidence'):
            with self.subTest(material=label):
                run_dir = self.new_run('schema-' + label)
                if label == 'finding':
                    write_json(
                        run_dir / 'findings' / FINDING_ID / 'finding.json',
                        invalid_finding)
                else:
                    invalid = static_evidence()
                    invalid['static']['verdict'] = 'NOT_A_VERDICT'
                    self.put_evidence(run_dir, invalid)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.blind_bundle,
                                 run_dir, FINDING_ID)

    def test_current_materials_rejects_empty_and_corrupt_archives(self):
        for label in ('empty', 'corrupt-both', 'corrupt-unrelated'):
            with self.subTest(case=label):
                run_dir = self.new_run('archive-' + label)
                directory = run_dir / 'evidence' / 'EV-STATIC'
                if label == 'corrupt-unrelated':
                    directory = run_dir / 'evidence' / 'EV-OTHER'
                    directory.mkdir()
                if label == 'empty':
                    for path in directory.iterdir():
                        path.unlink()
                else:
                    (directory / 'record.json').write_text(
                        '{broken', encoding='utf-8')
                    (directory / 'manifest.json').write_text(
                        '{broken', encoding='utf-8')
                self.assertError('STATE_CONFLICT',
                                 attribution_store.current_materials,
                                 run_dir, FINDING_ID)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.blind_bundle,
                                 run_dir, FINDING_ID)

    def test_removed_state_pinned_archive_fails_after_prior_record(self):
        run_dir = self.new_run('pinned-removed')
        static_dir = run_dir / 'evidence' / 'EV-STATIC'
        record_raw = (static_dir / 'record.json').read_bytes()
        manifest_raw = (static_dir / 'manifest.json').read_bytes()
        state_doc = read_json(run_dir / 'state.json')
        state_doc['findings'] = {FINDING_ID: {'stages': {'static': {
            'status': 'COMPLETED',
            'evidence': {
                'record_id': 'EV-STATIC',
                'record_sha256': sha256(record_raw),
                'manifest_sha256': sha256(manifest_raw),
            },
        }}}}
        write_json(run_dir / 'state.json', state_doc)
        stored = self.record_opinion(run_dir)
        import shutil
        shutil.rmtree(static_dir)
        self.assertError('MISSING_MATERIAL',
                         attribution_store.current_materials,
                         run_dir, FINDING_ID)
        self.assertError('MISSING_MATERIAL',
                         attribution_store.blind_bundle,
                         run_dir, FINDING_ID)
        self.assertEqual(
            stored,
            attribution_store.load_record(run_dir, FINDING_ID, stored['id']))

    def test_pinned_archive_digest_mismatch_is_a_state_conflict(self):
        run_dir = self.new_run('pinned-mismatch')
        static_dir = run_dir / 'evidence' / 'EV-STATIC'
        record_raw = (static_dir / 'record.json').read_bytes()
        manifest_raw = (static_dir / 'manifest.json').read_bytes()
        state_doc = read_json(run_dir / 'state.json')
        state_doc['findings'] = {FINDING_ID: {'stages': {'static': {
            'evidence': {
                'record_id': 'EV-STATIC',
                'record_sha256': sha256(record_raw),
                'manifest_sha256': sha256(manifest_raw),
            },
        }}}}
        write_json(run_dir / 'state.json', state_doc)
        (static_dir / 'manifest.json').write_bytes(manifest_raw + b'\n')
        self.assertError('STATE_CONFLICT',
                         attribution_store.current_materials,
                         run_dir, FINDING_ID)

    def test_accepts_real_judge_evidence_id_mapping_and_history(self):
        run_dir = self.new_run('judge-shape', with_dynamic=True)
        self.put_evidence(run_dir, review_evidence())
        static_dir = run_dir / 'evidence' / 'EV-STATIC'
        dynamic_dir = run_dir / 'evidence' / 'EV-DYNAMIC'
        static_record = (static_dir / 'record.json').read_bytes()
        static_manifest = (static_dir / 'manifest.json').read_bytes()
        dynamic_record = (dynamic_dir / 'record.json').read_bytes()
        dynamic_manifest = (dynamic_dir / 'manifest.json').read_bytes()
        verdict_raw = (run_dir / 'findings' / FINDING_ID
                       / 'verdict.json').read_bytes()
        old_judge = {
            'refs': ['findings/FIND-001/verdict.json'],
            'verdict_ref': 'findings/FIND-001/verdict.json',
            'verdict_sha256': 'a' * 64,
            'evidence_record_ids': {
                'static': 'EV-STATIC',
                'dynamic': None,
                'reviews': ['EV-REVIEW'],
            },
            'review_record_ids': ['EV-REVIEW'],
        }
        judge_evidence = {
            'refs': ['findings/FIND-001/verdict.json'],
            'verdict_ref': 'findings/FIND-001/verdict.json',
            'verdict_sha256': sha256(verdict_raw),
            'evidence_record_ids': {
                'static': 'EV-STATIC',
                'dynamic': 'EV-DYNAMIC',
                'reviews': ['EV-REVIEW'],
            },
            'review_record_ids': ['EV-REVIEW'],
        }
        state_doc = read_json(run_dir / 'state.json')
        state_doc['findings'] = {FINDING_ID: {'stages': {
            'static': {
                'status': 'COMPLETED',
                'evidence': {
                    'record_id': 'EV-STATIC',
                    'record_sha256': sha256(static_record),
                    'manifest_sha256': sha256(static_manifest),
                },
            },
            'dynamic': {
                'status': 'COMPLETED',
                'evidence': {
                    'record_id': 'EV-DYNAMIC',
                    'record_sha256': sha256(dynamic_record),
                    'manifest_sha256': sha256(dynamic_manifest),
                },
            },
            'judge': {
                'status': 'COMPLETED',
                'evidence': judge_evidence,
                'history': [old_judge],
            },
        }}}
        write_json(run_dir / 'state.json', state_doc)

        materials = attribution_store.current_materials(run_dir, FINDING_ID)
        ids = {item['id'] for item in materials}
        self.assertIn('evidence/EV-STATIC/record.json', ids)
        self.assertIn('evidence/EV-DYNAMIC/record.json', ids)
        self.assertIn('evidence/EV-REVIEW/record.json', ids)
        bundle = attribution_store.blind_bundle(run_dir, FINDING_ID)
        self.assertEqual({'static', 'dynamic'},
                         {item['kind'] for item in bundle['evidence']})
        stored = self.record_opinion(run_dir)
        self.assertEqual('ATT-EXECUTOR', stored['id'])
        self.assertEqual(
            {item['id']: item['sha256'] for item in materials},
            {item['id']: item['sha256']
             for item in stored['dependencies']})

    def test_record_opinion_validates_material_schemas_before_writing(self):
        for label in ('finding', 'evidence'):
            with self.subTest(material=label):
                run_dir = self.new_run('invalid-write-' + label)
                if label == 'finding':
                    invalid = valid_finding()
                    invalid['readiness'] = 'NOT_A_READINESS'
                    write_json(
                        run_dir / 'findings' / FINDING_ID / 'finding.json',
                        invalid)
                else:
                    invalid = static_evidence()
                    invalid['static']['verdict'] = 'NOT_A_VERDICT'
                    self.put_evidence(run_dir, invalid)
                self.assertError('STATE_CONFLICT',
                                 attribution_store.record_opinion,
                                 run_dir, self.opinion())
                self.assertFalse(
                    self.record_path(run_dir, 'ATT-EXECUTOR').exists())
                self.assertFalse((run_dir / 'attribution').exists())

    def test_publish_fsyncs_new_directories_and_identical_retry_fsyncs(self):
        run_dir = self.new_run('fsync-dirs')
        original_fsync = attribution_store._fsync_directory
        calls = []

        def tracking(path):
            calls.append(Path(path))
            return original_fsync(path)

        with mock.patch.object(attribution_store, '_fsync_directory',
                               side_effect=tracking):
            attribution_store.record_opinion(
                run_dir, self.opinion('EXECUTOR', 'ATT-FSYNC'))
        finding_dir = self.record_path(run_dir, 'ATT-FSYNC').parent
        self.assertIn(run_dir, calls)
        self.assertIn(run_dir / 'attribution', calls)
        self.assertIn(finding_dir, calls)
        stale = finding_dir / '.ATT-FSYNC.leftover.tmp'
        stale.write_bytes(b'partial')
        calls.clear()
        with mock.patch.object(attribution_store, '_fsync_directory',
                               side_effect=tracking):
            attribution_store.record_opinion(
                run_dir, self.opinion('EXECUTOR', 'ATT-FSYNC'))
        self.assertFalse(stale.exists())
        self.assertIn(finding_dir, calls)
        self.assertIn(run_dir, calls)
        self.assertIn(run_dir / 'attribution', calls)

    def test_failed_fsync_then_identical_retry_fsyncs_and_cleans_temp(self):
        run_dir = self.new_run('fsync-retry')
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-FIRST'))
        payload = self.opinion('EXECUTOR', 'ATT-RETRY')
        with mock.patch.object(attribution_store, '_fsync_directory',
                               side_effect=OSError('synthetic fsync failure')):
            with self.assertRaises(OSError):
                attribution_store.record_opinion(run_dir, payload)
        target = self.record_path(run_dir, 'ATT-RETRY')
        self.assertTrue(target.is_file())
        stale = target.parent / '.ATT-RETRY.leftover.tmp'
        stale.write_bytes(b'partial')
        calls = []
        original_fsync = attribution_store._fsync_directory

        def tracking(path):
            calls.append(Path(path))
            return original_fsync(path)

        with mock.patch.object(attribution_store, '_fsync_directory',
                               side_effect=tracking):
            stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual('ATT-RETRY', stored['id'])
        self.assertFalse(stale.exists())
        self.assertIn(target.parent, calls)

    def test_load_record_rejects_noncanonical_record_bytes(self):
        run_dir = self.new_run('noncanonical')
        stored = self.record_opinion(run_dir)
        path = self.record_path(run_dir, stored['id'])
        path.write_text(
            json.dumps(stored, sort_keys=True, separators=(',', ':')) + '\n',
            encoding='utf-8')
        self.assertNotEqual(canonical(stored), path.read_bytes())
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, stored['id'])

    # -- adjudications and derived status -------------------------------------

    def _material_ref(self, run_dir, material_id):
        return copy.deepcopy(next(
            item for item in attribution_store.current_materials(
                run_dir, FINDING_ID)
            if item['id'] == material_id))

    def _record_ref(self, run_dir, record_id):
        return {
            'id': record_id,
            'sha256': sha256(
                self.record_path(run_dir, record_id).read_bytes()),
        }

    def _conflict_run(self, name):
        run_dir = self.new_run(name)
        executor, blind = self._two_opinions(run_dir)
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED,
            public_difference='The opinions name different owners.')
        return run_dir, executor, blind, comparison

    def _adjudicate(self, run_dir, comparison, *, record_id='ATT-ADJ',
                    decision='TARGET',
                    rationale='The human adjudicator reviewed the record.',
                    evidence_refs=None, supersedes=None, actor='adjudicator-1',
                    created_at=CREATED, **kwargs):
        if evidence_refs is None:
            evidence_refs = [self._material_ref(
                run_dir, 'findings/{}/finding.json'.format(FINDING_ID))]
        return attribution_store.create_adjudication(
            run_dir, FINDING_ID, comparison, record_id, actor, created_at,
            decision, rationale, evidence_refs, supersedes, **kwargs)

    def _chain_adjudications(self, run_dir, comparison, decisions):
        records = []
        previous = None
        for index, decision in enumerate(decisions, 1):
            record = self._adjudicate(
                run_dir, comparison['id'],
                record_id='ATT-ADJ-{}'.format(index),
                decision=decision,
                rationale='Human decision {}.'.format(index),
                supersedes=previous)
            records.append(record)
            previous = self._record_ref(run_dir, record['id'])
        return records

    def _lost_static_resume_run(self, name):
        """Build the state shape produced after resume loses a static archive."""
        run_dir = self.new_run(name, with_dynamic=True, with_verdict=False)
        static_dir = run_dir / 'evidence' / 'EV-STATIC'
        static_record = (static_dir / 'record.json').read_bytes()
        static_manifest = (static_dir / 'manifest.json').read_bytes()
        dynamic_dir = run_dir / 'evidence' / 'EV-DYNAMIC'
        dynamic_record = (dynamic_dir / 'record.json').read_bytes()
        dynamic_manifest = (dynamic_dir / 'manifest.json').read_bytes()
        static_fingerprint = 'sha256:' + '1' * 64
        judge_fingerprint = 'sha256:' + '2' * 64
        dynamic_fingerprint = 'sha256:' + '3' * 64
        old_static = {
            'refs': ['evidence/EV-STATIC/record.json',
                     'evidence/EV-STATIC/manifest.json'],
            'record_id': 'EV-STATIC',
            'record_kind': 'static',
            'record_version': 'v1',
            'record_sha256': sha256(static_record),
            'manifest_sha256': sha256(static_manifest),
            'version': 1,
            'fingerprint': static_fingerprint,
        }
        old_judge = {
            'refs': ['findings/{}/verdict.json'.format(FINDING_ID)],
            'verdict_ref': 'findings/{}/verdict.json'.format(FINDING_ID),
            'verdict_sha256': 'b' * 64,
            'evidence_record_ids': {
                'static': 'EV-STATIC',
                'dynamic': 'EV-DYNAMIC',
                'reviews': [],
            },
            'review_record_ids': [],
            'version': 1,
            'fingerprint': judge_fingerprint,
        }
        current_dynamic = {
            'refs': ['evidence/EV-DYNAMIC/record.json',
                     'evidence/EV-DYNAMIC/manifest.json'],
            'record_id': 'EV-DYNAMIC',
            'record_kind': 'dynamic',
            'record_version': 'v1',
            'record_sha256': sha256(dynamic_record),
            'manifest_sha256': sha256(dynamic_manifest),
            'version': 1,
            'fingerprint': dynamic_fingerprint,
        }
        stages = {
            'static': {
                'status': 'PENDING', 'attempt': 0, 'evidence_version': 1,
                'fingerprint': None, 'evidence': None, 'error': None,
                'history': [old_static],
            },
            'dynamic': {
                'status': 'COMPLETED', 'attempt': 1, 'evidence_version': 1,
                'fingerprint': dynamic_fingerprint,
                'evidence': current_dynamic, 'error': None,
                'history': [],
            },
            'judge': {
                'status': 'PENDING', 'attempt': 0, 'evidence_version': 1,
                'fingerprint': None, 'evidence': None, 'error': None,
                'history': [old_judge],
            },
            'report': {
                'status': 'PENDING', 'attempt': 0, 'evidence_version': 1,
                'fingerprint': None, 'evidence': None, 'error': None,
                'history': [],
            },
        }
        tombstone = {
            'finding_id': FINDING_ID,
            'stage': 'static',
            'record_id': 'EV-STATIC',
            'record_sha256': sha256(static_record),
            'manifest_sha256': sha256(static_manifest),
            'reason': 'archive_missing',
        }
        state_doc = state.new_state(run_id=RUN_ID)
        state_doc['findings'] = {FINDING_ID: {'stages': stages}}
        state_doc['lost_evidence'] = [tombstone]
        state.validate_state(state_doc)
        write_json(run_dir / 'state.json', state_doc)
        import shutil
        shutil.rmtree(static_dir)
        return run_dir, state_doc, old_static

    def test_status_without_records_is_pending_and_does_not_write(self):
        run_dir = self.new_run('no-records')
        before = sorted(
            (path.relative_to(run_dir).as_posix(), path.read_bytes())
            for path in run_dir.rglob('*') if path.is_file())
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual({
            'finding_id': FINDING_ID,
            'review_state': 'PENDING',
            'current_owner': None,
            'confidence': None,
            'public_basis': None,
            'comparison_ref': None,
            'adjudication_ref': None,
            'public_difference': None,
            'disagreement_fields': [],
            'human_pending': False,
            'needs_review': True,
            'unresolved': False,
            'stale_reason_codes': [],
        }, status)
        self.assertFalse((run_dir / 'attribution').exists())
        after = sorted(
            (path.relative_to(run_dir).as_posix(), path.read_bytes())
            for path in run_dir.rglob('*') if path.is_file())
        self.assertEqual(before, after)

    def test_status_is_pending_until_a_current_comparison_exists(self):
        run_dir = self.new_run('pending-progress')
        executor = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR'))
        self.assertEqual(
            'PENDING',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND', owner='HARNESS'))
        self.assertEqual(
            'PENDING',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self.assertEqual(
            'ATTRIBUTION_CONFLICT',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        # A comparison whose materials are stale is not an adjudicable or
        # reportable current review: without an adjudication it is PENDING.
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('PENDING', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['comparison_ref'])
        self.assertIsNone(status['adjudication_ref'])
        self.assertFalse(status['human_pending'])
        self.assertTrue(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertEqual([], status['stale_reason_codes'])
        self.assertFalse(
            self.record_path(run_dir, 'ATT-ADJ').exists())

    def test_status_reports_conflict_agreement_and_both_undetermined(self):
        run_dir, _, _, comparison = self._conflict_run('status-conflict')
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ATTRIBUTION_CONFLICT', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertEqual(
            self._record_ref(run_dir, 'ATT-COMPARE'),
            status['comparison_ref'])
        self.assertIsNone(status['adjudication_ref'])
        self.assertEqual('The opinions name different owners.',
                         status['public_difference'])
        self.assertEqual(['owner', 'confidence', 'public_basis'],
                         status['disagreement_fields'])
        self.assertTrue(status['human_pending'])
        self.assertFalse(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertEqual([], status['stale_reason_codes'])

        agreed = self.new_run('status-agreed')
        executor = self.opinion(
            'EXECUTOR', 'ATT-EXECUTOR', owner='TARGET', confidence='HIGH',
            public_basis='executor public basis')
        blind = self.opinion(
            'BLIND', 'ATT-BLIND', owner='TARGET', confidence='LOW',
            public_basis='blind public basis')
        executor = attribution_store.record_opinion(agreed, executor)
        blind = attribution_store.record_opinion(agreed, blind)
        attribution_store.create_comparison(
            agreed, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        status = attribution_store.attribution_status(agreed, FINDING_ID)
        self.assertEqual('AGREED', status['review_state'])
        self.assertEqual('TARGET', status['current_owner'])
        self.assertEqual('LOW', status['confidence'])
        self.assertEqual('blind public basis', status['public_basis'])
        self.assertEqual(
            self._record_ref(agreed, 'ATT-COMPARE'),
            status['comparison_ref'])
        self.assertIsNone(status['adjudication_ref'])
        self.assertEqual(['confidence', 'public_basis'],
                         status['disagreement_fields'])
        self.assertFalse(status['human_pending'])
        self.assertFalse(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertEqual([], status['stale_reason_codes'])

        tied = self.new_run('status-agreed-tie')
        executor = self.opinion(
            'EXECUTOR', 'ATT-EXECUTOR', owner='TARGET', confidence='HIGH',
            public_basis='executor tie basis')
        blind = self.opinion(
            'BLIND', 'ATT-BLIND', owner='TARGET', confidence='HIGH',
            public_basis='blind tie basis')
        executor = attribution_store.record_opinion(tied, executor)
        blind = attribution_store.record_opinion(tied, blind)
        attribution_store.create_comparison(
            tied, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        status = attribution_store.attribution_status(tied, FINDING_ID)
        self.assertEqual('AGREED', status['review_state'])
        self.assertEqual('HIGH', status['confidence'])
        self.assertEqual('executor tie basis', status['public_basis'])

        unknown = self.new_run('status-undetermined')
        executor = self.opinion(
            'EXECUTOR', 'ATT-EXECUTOR', owner='UNDETERMINED',
            confidence='MEDIUM', public_basis='executor unknown basis')
        blind = self.opinion(
            'BLIND', 'ATT-BLIND', owner='UNDETERMINED',
            confidence='LOW', public_basis='blind unknown basis')
        executor = attribution_store.record_opinion(unknown, executor)
        blind = attribution_store.record_opinion(unknown, blind)
        attribution_store.create_comparison(
            unknown, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        status = attribution_store.attribution_status(unknown, FINDING_ID)
        self.assertEqual('UNDETERMINED', status['review_state'])
        self.assertEqual('UNDETERMINED', status['current_owner'])
        self.assertEqual('LOW', status['confidence'])
        self.assertEqual('blind unknown basis', status['public_basis'])
        self.assertTrue(status['unresolved'])
        self.assertFalse(status['human_pending'])
        self.assertFalse(status['needs_review'])
        self.assertEqual([], status['stale_reason_codes'])

    def test_create_adjudication_binds_exact_current_context(self):
        run_dir, executor, blind, comparison = self._conflict_run(
            'adjudicate-context')
        before = {
            record_id: self.record_path(run_dir, record_id).read_bytes()
            for record_id in ('ATT-EXECUTOR', 'ATT-BLIND', 'ATT-COMPARE')
        }
        evidence_refs = [
            self._material_ref(
                run_dir, 'findings/{}/finding.json'.format(FINDING_ID)),
        ]
        record = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='TARGET',
            rationale='The human adjudicator accepts the target cause.',
            evidence_refs=evidence_refs,
            review_refs=comparison['opinions'],
            dependencies=[{'id': 'forged', 'sha256': 'f' * 64}])
        self.assertEqual('ADJUDICATION', record['kind'])
        self.assertEqual(RUN_ID, record['run_id'])
        self.assertEqual(FINDING_ID, record['finding_id'])
        self.assertEqual('adjudicator-1', record['actor'])
        self.assertEqual(CREATED, record['created_at'])
        self.assertEqual('TARGET', record['decision'])
        self.assertEqual(
            'The human adjudicator accepts the target cause.',
            record['rationale'])
        self.assertEqual(evidence_refs, record['evidence_refs'])
        self.assertEqual(comparison['opinions'], record['review_refs'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-COMPARE'),
                         record['comparison'])
        self.assertIsNone(record['supersedes'])
        expected_dependencies = sorted(
            attribution_store.current_materials(run_dir, FINDING_ID)
            + record['review_refs'] + [record['comparison']],
            key=lambda item: item['id'])
        self.assertEqual(expected_dependencies, record['dependencies'])
        self.assertNotIn('forged',
                         {item['id'] for item in record['dependencies']})
        self.assertNotIn('status', record)
        self.assertNotIn('review_state', record)
        self.assertNotIn('state', record)
        for record_id, old_bytes in before.items():
            self.assertEqual(
                old_bytes, self.record_path(run_dir, record_id).read_bytes())
        self.assertEqual(
            canonical(record),
            self.record_path(run_dir, 'ATT-ADJ').read_bytes())
        self.assertEqual(record, attribution_store.load_record(
            run_dir, FINDING_ID, 'ATT-ADJ'))

        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('TARGET', status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertEqual(
            'The human adjudicator accepts the target cause.',
            status['public_basis'])
        self.assertEqual(record['comparison'], status['comparison_ref'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ'),
                         status['adjudication_ref'])
        self.assertEqual('The opinions name different owners.',
                         status['public_difference'])
        self.assertEqual(['owner', 'confidence', 'public_basis'],
                         status['disagreement_fields'])
        self.assertFalse(status['human_pending'])
        self.assertFalse(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertEqual([], status['stale_reason_codes'])
        self.assertTrue(executor)
        self.assertTrue(blind)

    def test_adjudication_supersedes_the_current_head_without_rewriting_it(self):
        run_dir, _, _, comparison = self._conflict_run('supersede')
        first = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-1',
            decision='TARGET', rationale='First human decision.')
        first_bytes = self.record_path(run_dir, 'ATT-ADJ-1').read_bytes()
        comparison_bytes = self.record_path(
            run_dir, 'ATT-COMPARE').read_bytes()
        second = self._adjudicate(
            run_dir, self._record_ref(run_dir, 'ATT-COMPARE'),
            record_id='ATT-ADJ-2',
            decision='HARNESS', rationale='Second human decision.',
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
        self.assertEqual(
            self._record_ref(run_dir, 'ATT-ADJ-1'),
            second['supersedes'])
        expected_dependencies = sorted(
            attribution_store.current_materials(run_dir, FINDING_ID)
            + second['review_refs'] + [second['comparison'],
                                       second['supersedes']],
            key=lambda item: item['id'])
        self.assertEqual(expected_dependencies, second['dependencies'])
        self.assertEqual(first_bytes,
                         self.record_path(run_dir, 'ATT-ADJ-1').read_bytes())
        self.assertEqual(comparison_bytes,
                         self.record_path(run_dir, 'ATT-COMPARE').read_bytes())
        self.assertEqual(first, attribution_store.load_record(
            run_dir, FINDING_ID, 'ATT-ADJ-1'))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('HARNESS', status['current_owner'])
        self.assertEqual('Second human decision.', status['public_basis'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ-2'),
                         status['adjudication_ref'])
        self.assertNotEqual(self._record_ref(run_dir, 'ATT-ADJ-1'),
                            status['adjudication_ref'])
        # A third decision can explicitly supersede the new head as well.
        third = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-3',
            decision='MIXED', rationale='Third human decision.',
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-2'))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('MIXED', status['current_owner'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ-3'),
                         status['adjudication_ref'])
        self.assertTrue(third)

        # A new adjudication must explicitly name the exact current head.
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ-4', decision='TARGET')
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ-4', decision='TARGET',
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-2'))
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ-4', decision='TARGET',
            supersedes={'id': 'ATT-ADJ-3', 'sha256': 'f' * 64})
        self.assertError(
            'BAD_ARGUMENTS', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ-4', decision='TARGET',
            supersedes='ATT-ADJ-3')
        self.assertFalse(
            self.record_path(run_dir, 'ATT-ADJ-4').exists())

    def test_first_adjudication_rejects_supersedes_and_self_reference(self):
        run_dir, _, _, comparison = self._conflict_run('first-supersedes')
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ', decision='TARGET',
            supersedes={'id': 'ATT-MISSING', 'sha256': 'a' * 64})
        self.assertError(
            'BAD_ARGUMENTS', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ', decision='TARGET',
            supersedes={'id': 'ATT-ADJ', 'sha256': 'a' * 64})
        self.assertFalse(
            self.record_path(run_dir, 'ATT-ADJ').exists())

    def test_adjudication_rejects_bad_inputs_without_writing(self):
        run_dir, executor, _, comparison = self._conflict_run(
            'bad-adjudication-input')
        evidence_refs = [self._material_ref(
            run_dir, 'findings/{}/finding.json'.format(FINDING_ID))]
        cases = [
            dict(rationale=None),
            dict(rationale=''),
            dict(decision='PENDING'),
            dict(decision='AGREED'),
            dict(decision='ATTRIBUTION_CONFLICT'),
            dict(decision=None),
            dict(created_at='2026-12-21T03:00:00+00:00'),
            dict(created_at='2026-12-21T03:00:00'),
            dict(created_at='2026-12-21T03:00:00z'),
            dict(created_at='2026-02-30T03:00:00Z'),
            dict(created_at='yesterday'),
            dict(created_at='2026-12-21 03:00:00Z'),
            dict(created_at='2026-12-21T03:00:00.1234567Z'),
            dict(actor=''),
            dict(record_id='../escape'),
            dict(evidence_refs=[]),
            dict(evidence_refs='findings/FIND-001/finding.json'),
            dict(evidence_refs=[{'id': 'findings/FIND-001/finding.json'}]),
            dict(evidence_refs=[{
                'id': 'findings/FIND-001/finding.json',
                'sha256': 'f' * 64}]),
            dict(evidence_refs=[{
                'id': 'findings/FIND-001/missing.json',
                'sha256': 'a' * 64}]),
            dict(evidence_refs=evidence_refs + evidence_refs),
            dict(review_refs=[
                comparison['opinions'][0],
                {'id': comparison['opinions'][1]['id'],
                 'sha256': 'f' * 64}]),
            dict(review_refs=[comparison['opinions'][0]]),
            dict(review_refs=[
                comparison['opinions'][0],
                comparison['opinions'][0]]),
            dict(comparison=executor['id']),
            dict(comparison={
                'id': comparison['id'],
                'sha256': 'f' * 64}),
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                kwargs = dict(record_id='ATT-BAD', decision='TARGET',
                              rationale='A valid rationale.',
                              evidence_refs=evidence_refs,
                              comparison=comparison['id'])
                kwargs.update(overrides)
                record_id = kwargs.pop('record_id')
                self.assertError(
                    'BAD_ARGUMENTS', self._adjudicate, run_dir,
                    kwargs.pop('comparison'), record_id=record_id, **kwargs)
                self.assertFalse(
                    self.record_path(run_dir, 'ATT-BAD').exists())
        self.assertError(
            'MISSING_MATERIAL', self._adjudicate, run_dir,
            'ATT-MISSING-COMPARE', record_id='ATT-BAD', decision='TARGET')
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.create_adjudication,
            run_dir, FINDING_ID, comparison['id'], 'ATT-BAD',
            'adjudicator-1', CREATED, 'TARGET',
            evidence_refs=evidence_refs)
        self.assertFalse(
            self.record_path(run_dir, 'ATT-BAD').exists())

    def test_bad_utc_review_refs_and_scope_fail_closed_on_stored_load(self):
        run_dir, _, _, comparison = self._conflict_run('stored-adjudication')
        record = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='TARGET', rationale='Stored decision.')
        path = self.record_path(run_dir, 'ATT-ADJ')
        good = path.read_bytes()
        bad_timestamps = (
            '2026-12-21T03:00:00+00:00',
            '2026-12-21T03:00:00',
            '2026-12-21T03:00:00z',
            'not-a-timestamp',
        )
        for value in bad_timestamps:
            candidate = {**record, 'created_at': value}
            path.write_bytes(canonical(candidate))
            with self.subTest(created_at=value):
                self.assertError(
                    'STATE_CONFLICT', attribution_store.load_record,
                    run_dir, FINDING_ID, 'ATT-ADJ')
        # A narrowed dependency scope must not validate as an ADJUDICATION.
        candidate = copy.deepcopy(record)
        candidate['dependencies'] = [
            item for item in candidate['dependencies']
            if item['id'].startswith('findings/')]
        path.write_bytes(canonical(candidate))
        self.assertError(
            'STATE_CONFLICT', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ')
        # Shifted or repeated review references are corrupt, not usable.
        candidate = copy.deepcopy(record)
        candidate['review_refs'] = [
            candidate['review_refs'][0], candidate['review_refs'][0]]
        path.write_bytes(canonical(candidate))
        self.assertError(
            'STATE_CONFLICT', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ')
        candidate = copy.deepcopy(record)
        candidate['review_refs'][1]['sha256'] = 'f' * 64
        path.write_bytes(canonical(candidate))
        self.assertError(
            'STATE_CONFLICT', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ')
        path.write_bytes(good)
        self.assertEqual(record, attribution_store.load_record(
            run_dir, FINDING_ID, 'ATT-ADJ'))

    def test_relevant_material_changes_make_adjudication_stale_without_fallback(
            self):
        scenarios = (
            'add-evidence', 'replace-evidence', 'remove-verdict',
            'add-verdict', 'replace-finding')
        for label in scenarios:
            with self.subTest(change=label):
                run_dir = self.new_run('stale-' + label,
                                       with_verdict=label != 'add-verdict')
                executor, blind = self._two_opinions(run_dir)
                comparison = attribution_store.create_comparison(
                    run_dir, FINDING_ID, executor['id'], blind['id'],
                    record_id='ATT-COMPARE', actor='host',
                    created_at=CREATED)
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-1',
                    decision='TARGET', rationale='First decision.')
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-2',
                    decision='HARNESS', rationale='Second decision.',
                    supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
                bytes_before = {
                    record_id: self.record_path(
                        run_dir, record_id).read_bytes()
                    for record_id in ('ATT-ADJ-1', 'ATT-ADJ-2',
                                      'ATT-COMPARE')}
                if label == 'add-evidence':
                    self.put_evidence(run_dir, static_evidence('EV-NEW'))
                elif label == 'replace-evidence':
                    changed = static_evidence()
                    changed['static']['reason'] = 'Changed evidence.'
                    self.put_evidence(run_dir, changed)
                elif label == 'remove-verdict':
                    (run_dir / 'findings' / FINDING_ID
                     / 'verdict.json').unlink()
                elif label == 'add-verdict':
                    write_json(
                        run_dir / 'findings' / FINDING_ID / 'verdict.json',
                        valid_verdict())
                else:
                    changed = valid_finding()
                    changed['title'] = 'Changed finding title'
                    write_json(
                        run_dir / 'findings' / FINDING_ID / 'finding.json',
                        changed)
                status = attribution_store.attribution_status(
                    run_dir, FINDING_ID)
                self.assertEqual('STALE', status['review_state'])
                self.assertIsNone(status['current_owner'])
                self.assertIsNone(status['confidence'])
                self.assertIsNone(status['public_basis'])
                self.assertEqual(
                    self._record_ref(run_dir, 'ATT-ADJ-2'),
                    status['adjudication_ref'])
                self.assertFalse(status['human_pending'])
                self.assertTrue(status['needs_review'])
                self.assertFalse(status['unresolved'])
                self.assertIn('MATERIALS_CHANGED',
                              status['stale_reason_codes'])
                for code in status['stale_reason_codes']:
                    self.assertRegex(code, r'^[A-Z_]+$')
                for record_id, old_bytes in bytes_before.items():
                    self.assertEqual(
                        old_bytes,
                        self.record_path(run_dir, record_id).read_bytes())
                # Loading never rewrites or silently relabels an old record.
                self.assertEqual(
                    'ADJUDICATION',
                    attribution_store.load_record(
                        run_dir, FINDING_ID, 'ATT-ADJ-2')['kind'])

    def test_removed_or_replaced_bound_records_make_adjudication_stale(self):
        delete_cases = ('delete-review', 'delete-comparison',
                        'delete-predecessor')
        for label in delete_cases:
            with self.subTest(change=label):
                run_dir, _, _, comparison = self._conflict_run(
                    'bound-' + label)
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-1',
                    decision='TARGET', rationale='First decision.')
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-2',
                    decision='HARNESS', rationale='Second decision.',
                    supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
                if label == 'delete-review':
                    self.record_path(run_dir, 'ATT-BLIND').unlink()
                elif label == 'delete-comparison':
                    self.record_path(run_dir, 'ATT-COMPARE').unlink()
                else:
                    self.record_path(run_dir, 'ATT-ADJ-1').unlink()
                status = attribution_store.attribution_status(
                    run_dir, FINDING_ID)
                self.assertEqual('STALE', status['review_state'])
                self.assertIsNone(status['current_owner'])
                self.assertIsNone(status['confidence'])
                self.assertIsNone(status['public_basis'])
                self.assertTrue(status['needs_review'])
                self.assertIn('INDEXED_RECORD_MISSING',
                              status['stale_reason_codes'])
                for code in status['stale_reason_codes']:
                    self.assertRegex(code, r'^[A-Z_]+$')

        replace_cases = (
            ('replace-review', 'ATT-BLIND', 'public_basis',
             'Replaced public basis.'),
            ('replace-comparison', 'ATT-COMPARE', 'public_difference',
             'Replaced difference.'),
            ('replace-predecessor', 'ATT-ADJ-1', 'rationale',
             'Replaced predecessor rationale.'),
        )
        for label, record_id, field, value in replace_cases:
            with self.subTest(change=label):
                run_dir, _, _, comparison = self._conflict_run(
                    'bound-' + label)
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-1',
                    decision='TARGET', rationale='First decision.')
                self._adjudicate(
                    run_dir, comparison['id'], record_id='ATT-ADJ-2',
                    decision='HARNESS', rationale='Second decision.',
                    supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
                path = self.record_path(run_dir, record_id)
                changed = read_json(path)
                changed[field] = value
                path.write_bytes(canonical(changed))
                self.assertError(
                    'STATE_CONFLICT', attribution_store.attribution_status,
                    run_dir, FINDING_ID)
                self.assertError(
                    'STATE_CONFLICT', attribution_store.load_record,
                    run_dir, FINDING_ID, record_id)

    def test_unrelated_changes_do_not_affect_the_adjudicated_status(self):
        run_dir, _, _, comparison = self._conflict_run('unrelated-decision')
        self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='HARNESS', rationale='Current decision.')
        before = self.record_path(run_dir, 'ATT-ADJ').read_bytes()
        write_json(run_dir / 'reports' / 'summary.json', {'title': SENTINEL})
        write_json(run_dir / 'findings' / FINDING_ID / 'history'
                   / 'verdict-old.json', {'body': SENTINEL})
        write_json(run_dir / 'logs' / 'run.log', {'body': SENTINEL})
        write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                   valid_finding('FIND-002'))
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-UNRELATED'))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('HARNESS', status['current_owner'])
        self.assertEqual('Current decision.', status['public_basis'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ'),
                         status['adjudication_ref'])
        self.assertEqual([], status['stale_reason_codes'])
        self.assertEqual(before,
                         self.record_path(run_dir, 'ATT-ADJ').read_bytes())

    def test_re_review_and_new_adjudication_recover_from_a_stale_head(self):
        run_dir, _, _, comparison = self._conflict_run('re-review')
        first = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-1',
            decision='TARGET', rationale='First decision.')
        first_bytes = self.record_path(run_dir, 'ATT-ADJ-1').read_bytes()
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        self.assertEqual(
            'STALE', attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        executor = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR-2',
                                  owner='HARNESS', confidence='HIGH',
                                  public_basis='new executor basis'))
        blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND-2',
                                  owner='HARNESS', confidence='HIGH',
                                  public_basis='new blind basis'))
        comparison_two = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE-2', actor='host', created_at=CREATED)
        # The stale comparison cannot be adjudicated again.
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ-REJECTED',
            decision='TARGET',
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
        self.assertFalse(
            self.record_path(run_dir, 'ATT-ADJ-REJECTED').exists())
        second = self._adjudicate(
            run_dir, comparison_two['id'], record_id='ATT-ADJ-2',
            decision='HARNESS', rationale='New decision for new materials.',
            evidence_refs=[
                self._material_ref(
                    run_dir,
                    'findings/{}/finding.json'.format(FINDING_ID)),
                self._material_ref(
                    run_dir, 'evidence/EV-NEW/record.json')],
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
        self.assertEqual(comparison_two['opinions'], second['review_refs'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ-1'),
                         second['supersedes'])
        expected_dependencies = sorted(
            attribution_store.current_materials(run_dir, FINDING_ID)
            + second['review_refs'] + [second['comparison'],
                                       second['supersedes']],
            key=lambda item: item['id'])
        self.assertEqual(expected_dependencies, second['dependencies'])
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('HARNESS', status['current_owner'])
        self.assertEqual('New decision for new materials.',
                         status['public_basis'])
        self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ-2'),
                         status['adjudication_ref'])
        self.assertEqual([], status['stale_reason_codes'])
        self.assertEqual(first_bytes,
                         self.record_path(run_dir, 'ATT-ADJ-1').read_bytes())
        self.assertTrue(first)

    def test_concurrent_adjudications_against_one_head_have_one_winner(self):
        run_dir, _, _, comparison = self._conflict_run('adjudication-race')
        evidence_refs = [self._material_ref(
            run_dir, 'findings/{}/finding.json'.format(FINDING_ID))]
        results = self._run_threads(
            lambda item: self._adjudicate(
                run_dir, comparison['id'], record_id=item[0],
                decision=item[1], rationale='Race decision.',
                evidence_refs=evidence_refs),
            [('ATT-RACE-A', 'TARGET'), ('ATT-RACE-B', 'HARNESS')])
        successes = [item[1] for item in results if item[0] == 'ok']
        failures = [item[1] for item in results if item[0] == 'error']
        self.assertEqual(1, len(successes))
        self.assertEqual(['STATE_CONFLICT'], failures)
        winner = successes[0]
        loser_id = ('ATT-RACE-B' if winner['id'] == 'ATT-RACE-A'
                    else 'ATT-RACE-A')
        self.assertFalse(self.record_path(run_dir, loser_id).exists())
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual(winner['decision'], status['current_owner'])
        self.assertEqual(self._record_ref(run_dir, winner['id']),
                         status['adjudication_ref'])
        # Two explicit successors of the same current head also fork once.
        results = self._run_threads(
            lambda item: self._adjudicate(
                run_dir, comparison['id'], record_id=item[0],
                decision=item[1], rationale='Race superseding decision.',
                evidence_refs=evidence_refs,
                supersedes=self._record_ref(run_dir, winner['id'])),
            [('ATT-RACE-C', 'TARGET'), ('ATT-RACE-D', 'HARNESS')])
        successes = [item[1] for item in results if item[0] == 'ok']
        failures = [item[1] for item in results if item[0] == 'error']
        self.assertEqual(1, len(successes))
        self.assertEqual(['STATE_CONFLICT'], failures)
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual(successes[0]['decision'], status['current_owner'])
        self.assertEqual(self._record_ref(run_dir, successes[0]['id']),
                         status['adjudication_ref'])

    def test_status_is_read_only_and_adjudication_writes_take_the_lock(self):
        run_dir, _, _, comparison = self._conflict_run('adjudication-locks')
        original_lock = attribution_store.run_store.workspace_lock
        calls = []

        def tracking_lock(root):
            calls.append(Path(root))
            return original_lock(root)

        with mock.patch.object(attribution_store.run_store,
                               'workspace_lock', tracking_lock):
            attribution_store.attribution_status(run_dir, FINDING_ID)
            attribution_store.load_record(
                run_dir, FINDING_ID, 'ATT-EXECUTOR')
            attribution_store.current_materials(run_dir, FINDING_ID)
            self.assertEqual([], calls)
            first = self._adjudicate(
                run_dir, comparison['id'], record_id='ATT-ADJ-1',
                decision='TARGET', rationale='First locked decision.')
            self.assertEqual(1, len(calls))
            attribution_store.attribution_status(run_dir, FINDING_ID)
            self.assertEqual(1, len(calls))
            second = self._adjudicate(
                run_dir, comparison['id'], record_id='ATT-ADJ-2',
                decision='HARNESS', rationale='Second locked decision.',
                supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
            self.assertEqual(2, len(calls))
            attribution_store.attribution_status(run_dir, FINDING_ID)
            self.assertEqual(2, len(calls))
            with original_lock(run_dir.parent.parent):
                held = attribution_store.create_adjudication_locked(
                    run_dir, FINDING_ID, comparison['id'], 'ATT-ADJ-3',
                    'adjudicator-1', CREATED, 'TARGET',
                    'Held lock decision.',
                    [self._material_ref(
                        run_dir,
                        'findings/{}/finding.json'.format(FINDING_ID))],
                    self._record_ref(run_dir, 'ATT-ADJ-2'))
            self.assertEqual(2, len(calls))
            self.assertEqual('ATT-ADJ-3', held['id'])
            status = attribution_store.attribution_status(
                run_dir, FINDING_ID)
            self.assertEqual(2, len(calls))
            self.assertEqual('TARGET', status['current_owner'])
            self.assertEqual(self._record_ref(run_dir, 'ATT-ADJ-3'),
                             status['adjudication_ref'])
        self.assertTrue(first and second)

    def test_corrupt_records_fail_closed_in_status_and_chain_validation(self):
        run_dir, _, _, comparison = self._conflict_run('corrupt-status')
        self.assertError(
            'MISSING_MATERIAL', attribution_store.attribution_status,
            run_dir, 'FIND-999')
        broken = self.record_path(run_dir, 'ATT-BROKEN')
        broken.write_text('{broken', encoding='utf-8')
        self.assertError(
            'STATE_CONFLICT', attribution_store.attribution_status,
            run_dir, FINDING_ID)
        broken.write_bytes(canonical({
            **self.opinion('EXECUTOR', 'ATT-BROKEN'),
            'unexpected_field': SENTINEL,
        }))
        self.assertError(
            'STATE_CONFLICT', attribution_store.attribution_status,
            run_dir, FINDING_ID)
        broken.unlink()
        self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-1',
            decision='TARGET', rationale='First decision.')
        self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-2',
            decision='HARNESS', rationale='Second decision.',
            supersedes=self._record_ref(run_dir, 'ATT-ADJ-1'))
        # A stored self-reference is never a valid chain link.
        path = self.record_path(run_dir, 'ATT-ADJ-2')
        saved_second = path.read_bytes()
        changed = read_json(path)
        changed['supersedes'] = {
            'id': 'ATT-ADJ-2', 'sha256': 'a' * 64}
        changed['dependencies'].append(
            {'id': 'ATT-ADJ-2', 'sha256': 'a' * 64})
        path.write_bytes(canonical(changed))
        self.rebuild_index(run_dir)
        self.assertError(
            'STATE_CONFLICT', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ-2')
        self.assertError(
            'STATE_CONFLICT', attribution_store.attribution_status,
            run_dir, FINDING_ID)
        path.write_bytes(saved_second)
        self.rebuild_index(run_dir)
        # Rewriting the older record so the two records supersede each other
        # creates a cycle that status must report rather than pick a winner.
        path_one = self.record_path(run_dir, 'ATT-ADJ-1')
        saved_first = path_one.read_bytes()
        changed = read_json(path_one)
        changed['supersedes'] = self._record_ref(run_dir, 'ATT-ADJ-2')
        changed['dependencies'].append(
            self._record_ref(run_dir, 'ATT-ADJ-2'))
        changed['dependencies'].sort(key=lambda item: item['id'])
        path_one.write_bytes(canonical(changed))
        self.rebuild_index(run_dir)
        self.assertError(
            'STATE_CONFLICT', attribution_store.attribution_status,
            run_dir, FINDING_ID)
        path_one.write_bytes(saved_first)
        self.rebuild_index(run_dir)
        # A second unsuperseded record is ambiguous, never chosen by time.
        fork = read_json(path)
        fork['id'] = 'ATT-ADJ-3'
        fork['supersedes'] = self._record_ref(run_dir, 'ATT-ADJ-1')
        fork['rationale'] = 'Forked decision.'
        self.record_path(run_dir, 'ATT-ADJ-3').write_bytes(canonical(fork))
        self.rebuild_index(run_dir)
        self.assertError(
            'STATE_CONFLICT', attribution_store.attribution_status,
            run_dir, FINDING_ID)

    def test_cross_finding_and_cycle_references_are_rejected(self):
        run_dir, _, _, comparison = self._conflict_run('cross-finding')
        first = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ-1',
            decision='TARGET', rationale='First decision.')
        # Add a second finding with its own valid materials, opinions,
        # comparison and adjudication. References never cross that boundary.
        write_json(run_dir / 'findings' / 'FIND-002' / 'finding.json',
                   valid_finding('FIND-002'))
        second_finding = 'FIND-002'
        executor = self.opinion('EXECUTOR', 'ATT-EXECUTOR-2',
                                finding_id=second_finding, owner='TARGET')
        blind = self.opinion('BLIND', 'ATT-BLIND-2',
                             finding_id=second_finding, owner='HARNESS')
        executor = attribution_store.record_opinion(run_dir, executor)
        blind = attribution_store.record_opinion(run_dir, blind)
        comparison_two = attribution_store.create_comparison(
            run_dir, second_finding, executor['id'], blind['id'],
            record_id='ATT-COMPARE-2', actor='host', created_at=CREATED)
        with self.assertRaises(CommandError):
            attribution_store.create_adjudication(
                run_dir, second_finding, comparison['id'],
                'ATT-ADJ-2', 'adjudicator-1', CREATED, 'TARGET',
                'Cross-finding comparison.', [
                    {'id': 'findings/FIND-002/finding.json',
                     'sha256': sha256(
                         (run_dir / 'findings' / second_finding
                          / 'finding.json').read_bytes())}])
        record_two = attribution_store.create_adjudication(
            run_dir, second_finding, comparison_two['id'],
            'ATT-ADJ-2', 'adjudicator-1', CREATED, 'HARNESS',
            'Second finding decision.', [
                {'id': 'findings/FIND-002/finding.json',
                 'sha256': sha256(
                     (run_dir / 'findings' / second_finding
                      / 'finding.json').read_bytes())}])
        self.assertEqual(second_finding, record_two['finding_id'])
        self.assertError(
            'STATE_CONFLICT', attribution_store.create_adjudication,
            run_dir, second_finding, comparison_two['id'],
            'ATT-ADJ-3', 'adjudicator-1', CREATED, 'TARGET',
            'Cross-finding predecessor.', [
                {'id': 'findings/FIND-002/finding.json',
                 'sha256': sha256(
                     (run_dir / 'findings' / second_finding
                      / 'finding.json').read_bytes())}],
            self._record_ref(run_dir, first['id']))
        self.assertFalse(
            self.record_path(run_dir, 'ATT-ADJ-3',
                             'FIND-002').exists())

    def test_adjudication_is_idempotent_and_retry_fails_closed_when_stale(self):
        run_dir, _, _, comparison = self._conflict_run('adjudication-retry')
        first = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='TARGET', rationale='Idempotent decision.')
        path = self.record_path(run_dir, 'ATT-ADJ')
        before = path.read_bytes()
        again = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='TARGET', rationale='Idempotent decision.')
        self.assertEqual(first, again)
        self.assertEqual(before, path.read_bytes())
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ', decision='HARNESS',
            rationale='Changed rationale for the same id.')
        self.assertEqual(before, path.read_bytes())
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        self.assertError(
            'STATE_CONFLICT', self._adjudicate, run_dir,
            comparison['id'], record_id='ATT-ADJ', decision='TARGET',
            rationale='Idempotent decision.')
        self.assertEqual(before, path.read_bytes())

    def test_adjudication_can_explicitly_decide_undetermined(self):
        run_dir, _, _, comparison = self._conflict_run('adjudicate-unknown')
        record = self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='UNDETERMINED',
            rationale='The human could not attribute the crash.')
        self.assertEqual('UNDETERMINED', record['decision'])
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('UNDETERMINED', status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertEqual('The human could not attribute the crash.',
                         status['public_basis'])
        self.assertFalse(status['human_pending'])
        self.assertFalse(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertEqual([], status['stale_reason_codes'])

    # -- durable attribution index --------------------------------------------

    def test_index_manifest_lists_sorted_records_with_exact_digests(self):
        run_dir = self.new_run('index-manifest')
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-Z'))
        attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-A', owner='HARNESS'))
        path = self.index_path(run_dir)
        self.assertTrue(path.is_file())
        document = read_json(path)
        self.assertEqual({'version', 'records'}, set(document))
        self.assertEqual(1, document['version'])
        self.assertEqual(['ATT-A', 'ATT-Z'],
                         [entry['id'] for entry in document['records']])
        for entry in document['records']:
            record_path = self.record_path(run_dir, entry['id'])
            record = read_json(record_path)
            self.assertEqual({'id', 'kind', 'sha256'}, set(entry))
            self.assertEqual(record['kind'], entry['kind'])
            self.assertEqual(sha256(record_path.read_bytes()),
                             entry['sha256'])
        self.assertEqual(canonical(document), path.read_bytes())

    def test_index_publish_failure_is_repaired_by_identical_retry(self):
        run_dir = self.new_run('index-retry')
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-FIRST'))
        payload = self.opinion('EXECUTOR', 'ATT-SECOND')
        with mock.patch.object(attribution_store, '_write_index',
                               side_effect=OSError('synthetic index failure')):
            with self.assertRaises(OSError):
                attribution_store.record_opinion(run_dir, payload)
        target = self.record_path(run_dir, 'ATT-SECOND')
        self.assertTrue(target.is_file())
        self.assertEqual({'ATT-FIRST'}, set(self.index_entries(run_dir)))
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual('ATT-SECOND', stored['id'])
        entries = self.index_entries(run_dir)
        self.assertEqual({'ATT-FIRST', 'ATT-SECOND'}, set(entries))
        self.assertEqual(sha256(target.read_bytes()),
                         entries['ATT-SECOND']['sha256'])
        self.assertEqual(canonical(read_json(self.index_path(run_dir))),
                         self.index_path(run_dir).read_bytes())

    def test_missing_index_with_existing_records_fails_closed_and_retry_repairs(
            self):
        run_dir = self.new_run('missing-index')
        payload = self.opinion('EXECUTOR', 'ATT-ONLY')
        attribution_store.record_opinion(run_dir, payload)
        self.index_path(run_dir).unlink()
        self.assertError('STATE_CONFLICT', attribution_store.attribution_status,
                         run_dir, FINDING_ID)
        self.assertError('STATE_CONFLICT', attribution_store.load_record,
                         run_dir, FINDING_ID, 'ATT-ONLY')
        stored = attribution_store.record_opinion(run_dir, payload)
        self.assertEqual('ATT-ONLY', stored['id'])
        self.assertEqual({'ATT-ONLY'}, set(self.index_entries(run_dir)))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('PENDING', status['review_state'])

    def test_deleted_sole_adjudication_is_stale_without_opinion_fallback(self):
        run_dir = self.new_run('deleted-sole-adjudication')
        executor = attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR',
                                  owner='TARGET', confidence='HIGH',
                                  public_basis='executor basis'))
        blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND',
                                  owner='TARGET', confidence='HIGH',
                                  public_basis='blind basis'))
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, executor['id'], blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='HARNESS', rationale='The human overrode agreement.')
        self.assertEqual(
            'ADJUDICATED',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        self.record_path(run_dir, 'ATT-ADJ').unlink()
        self.assertIn('ATT-ADJ', self.index_entries(run_dir))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertFalse(status['human_pending'])
        self.assertTrue(status['needs_review'])
        self.assertFalse(status['unresolved'])
        self.assertIn('INDEXED_RECORD_MISSING',
                      status['stale_reason_codes'])
        self.assertError(
            'MISSING_MATERIAL', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ')

    def test_deleted_adjudication_head_does_not_fall_back_to_predecessor(self):
        run_dir, _, _, comparison = self._conflict_run('deleted-head')
        self._chain_adjudications(
            run_dir, comparison, ['TARGET', 'HARNESS'])
        self.assertEqual(
            'HARNESS',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['current_owner'])
        self.record_path(run_dir, 'ATT-ADJ-2').unlink()
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertTrue(status['needs_review'])
        self.assertIn('INDEXED_RECORD_MISSING',
                      status['stale_reason_codes'])
        self.assertTrue(
            self.record_path(run_dir, 'ATT-ADJ-1').is_file())
        self.assertError(
            'STATE_CONFLICT', attribution_store.load_record,
            run_dir, FINDING_ID, 'ATT-ADJ-1')

    def test_deleted_older_chain_member_with_coherent_index_is_stale(self):
        run_dir, _, _, comparison = self._conflict_run('deleted-intermediate')
        self._chain_adjudications(
            run_dir, comparison,
            ['TARGET', 'HARNESS', 'TARGET', 'HARNESS'])
        self.assertEqual(
            'ADJUDICATED',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        entries = self.index_entries(run_dir)
        self.record_path(run_dir, 'ATT-ADJ-2').unlink()
        del entries['ATT-ADJ-2']
        self.write_index_entries(run_dir, entries)
        # The current head still directly references its intact predecessor;
        # only recursion through that predecessor finds the missing link.
        self.assertTrue(
            self.record_path(run_dir, 'ATT-ADJ-3').is_file())
        self.assertTrue(
            self.record_path(run_dir, 'ATT-ADJ-4').is_file())
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertTrue(status['needs_review'])
        self.assertIn('SUPERSEDES_MISSING', status['stale_reason_codes'])

    def test_replaced_older_chain_member_with_coherent_index_is_stale(self):
        run_dir, _, _, comparison = self._conflict_run('replaced-intermediate')
        self._chain_adjudications(
            run_dir, comparison,
            ['TARGET', 'HARNESS', 'TARGET', 'HARNESS'])
        path = self.record_path(run_dir, 'ATT-ADJ-2')
        changed = read_json(path)
        changed['rationale'] = 'Replaced intermediate rationale.'
        path.write_bytes(canonical(changed))
        entries = self.index_entries(run_dir)
        entries['ATT-ADJ-2']['sha256'] = sha256(path.read_bytes())
        self.write_index_entries(run_dir, entries)
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertIn('SUPERSEDES_DIGEST_MISMATCH',
                      status['stale_reason_codes'])

    def test_non_adjudication_predecessor_with_coherent_index_is_stale(self):
        run_dir, _, _, comparison = self._conflict_run('wrong-predecessor-kind')
        self._chain_adjudications(run_dir, comparison, ['TARGET', 'HARNESS'])
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXTRA'))
        path = self.record_path(run_dir, 'ATT-ADJ-2')
        changed = read_json(path)
        changed['supersedes'] = self._record_ref(run_dir, 'ATT-EXTRA')
        changed['dependencies'] = [
            item for item in changed['dependencies']
            if item['id'] != 'ATT-ADJ-1']
        changed['dependencies'].append(
            self._record_ref(run_dir, 'ATT-EXTRA'))
        changed['dependencies'].sort(key=lambda item: item['id'])
        path.write_bytes(canonical(changed))
        self.rebuild_index(run_dir)
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertIsNone(status['confidence'])
        self.assertIsNone(status['public_basis'])
        self.assertIn('SUPERSEDES_KIND', status['stale_reason_codes'])

    def test_index_digest_kind_and_corruption_fail_closed(self):
        cases = ('record-digest', 'index-digest', 'index-kind',
                 'corrupt-index', 'index-version', 'index-unsorted')
        for label in cases:
            with self.subTest(case=label):
                run_dir = self.new_run('index-corrupt-' + label)
                attribution_store.record_opinion(
                    run_dir, self.opinion('EXECUTOR', 'ATT-Z'))
                attribution_store.record_opinion(
                    run_dir, self.opinion('BLIND', 'ATT-A', owner='HARNESS'))
                if label == 'record-digest':
                    path = self.record_path(run_dir, 'ATT-Z')
                    changed = read_json(path)
                    changed['public_basis'] = 'Replaced record bytes.'
                    path.write_bytes(canonical(changed))
                else:
                    path = self.index_path(run_dir)
                    document = read_json(path)
                    if label == 'index-digest':
                        document['records'][0]['sha256'] = 'f' * 64
                    elif label == 'index-kind':
                        document['records'][0]['kind'] = (
                            'EXECUTOR'
                            if document['records'][0]['kind'] == 'BLIND'
                            else 'BLIND')
                    elif label == 'index-version':
                        document['version'] = 2
                    elif label == 'index-unsorted':
                        document['records'].reverse()
                    if label == 'corrupt-index':
                        path.write_text('{broken', encoding='utf-8')
                    else:
                        write_json(path, document)
                self.assertError(
                    'STATE_CONFLICT', attribution_store.attribution_status,
                    run_dir, FINDING_ID)

    def test_corrupt_index_blocks_new_publish_without_leaving_a_record(self):
        run_dir = self.new_run('index-blocks-publish')
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-ONE'))
        document = read_json(self.index_path(run_dir))
        document['records'][0]['sha256'] = 'f' * 64
        write_json(self.index_path(run_dir), document)
        self.assertError(
            'STATE_CONFLICT', attribution_store.record_opinion,
            run_dir, self.opinion('EXECUTOR', 'ATT-TWO'))
        self.assertFalse(self.record_path(run_dir, 'ATT-TWO').exists())
        self.assertNotIn('ATT-TWO', self.index_entries(run_dir))

    def test_lone_surrogate_text_is_bad_arguments_not_internal_error(self):
        run_dir = self.new_run('lone-surrogate')
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.record_opinion, run_dir,
            self.opinion('EXECUTOR', 'ATT-SURROGATE',
                         private_reason='bad\ud800text'))
        self.assertFalse(
            self.record_path(run_dir, 'ATT-SURROGATE').exists())
        self.assertError(
            'BAD_ARGUMENTS', attribution_store.record_opinion, run_dir,
            self.opinion('EXECUTOR', 'ATT-SURROGATE-ACTOR',
                         actor='bad\ud800actor'))
        run_dir, _, _, comparison = self._conflict_run('lone-surrogate-adj')
        self.assertError(
            'BAD_ARGUMENTS', self._adjudicate, run_dir, comparison['id'],
            record_id='ATT-SURROGATE-ADJ', decision='TARGET',
            rationale='bad\ud800rationale')
        self.assertFalse(
            self.record_path(run_dir, 'ATT-SURROGATE-ADJ').exists())

    # -- lost-evidence tombstones ---------------------------------------------

    def test_resume_lost_static_tombstone_allows_attribution_and_stale_status(
            self):
        run_dir, _, _ = self._lost_static_resume_run('lost-static-resume')
        materials = attribution_store.current_materials(run_dir, FINDING_ID)
        material_ids = {item['id'] for item in materials}
        self.assertNotIn('evidence/EV-STATIC/record.json', material_ids)
        self.assertIn('evidence/EV-DYNAMIC/record.json', material_ids)
        bundle = attribution_store.blind_bundle(run_dir, FINDING_ID)
        self.assertEqual(['dynamic'],
                         [item['kind'] for item in bundle['evidence']])
        attribution_store.record_opinion(
            run_dir, self.opinion('EXECUTOR', 'ATT-EXECUTOR'))
        self.assertEqual(
            'PENDING',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        blind = attribution_store.record_opinion(
            run_dir, self.opinion('BLIND', 'ATT-BLIND', owner='HARNESS'))
        comparison = attribution_store.create_comparison(
            run_dir, FINDING_ID, 'ATT-EXECUTOR', blind['id'],
            record_id='ATT-COMPARE', actor='host', created_at=CREATED)
        self.assertEqual(
            'ATTRIBUTION_CONFLICT',
            attribution_store.attribution_status(
                run_dir, FINDING_ID)['review_state'])
        self._adjudicate(
            run_dir, comparison['id'], record_id='ATT-ADJ',
            decision='TARGET', rationale='Recovered branch decision.')
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('ADJUDICATED', status['review_state'])
        self.assertEqual('TARGET', status['current_owner'])
        self.put_evidence(run_dir, static_evidence('EV-NEW'))
        status = attribution_store.attribution_status(run_dir, FINDING_ID)
        self.assertEqual('STALE', status['review_state'])
        self.assertIsNone(status['current_owner'])
        self.assertTrue(status['needs_review'])
        self.assertIn('MATERIALS_CHANGED', status['stale_reason_codes'])

    def test_tombstone_exemption_requires_exact_history_and_never_current(self):
        cases = ('current-stage', 'wrong-record-digest', 'wrong-manifest-digest',
                 'wrong-reason', 'extra-field', 'wrong-stage')
        for label in cases:
            with self.subTest(case=label):
                run_dir, state_doc, old_static = self._lost_static_resume_run(
                    'tombstone-' + label)
                tombstone = state_doc['lost_evidence'][0]
                if label == 'current-stage':
                    static_stage = state_doc['findings'][FINDING_ID][
                        'stages']['static']
                    static_stage['status'] = 'COMPLETED'
                    static_stage['fingerprint'] = old_static['fingerprint']
                    static_stage['evidence'] = copy.deepcopy(old_static)
                elif label == 'wrong-record-digest':
                    tombstone['record_sha256'] = 'f' * 64
                elif label == 'wrong-manifest-digest':
                    tombstone['manifest_sha256'] = 'f' * 64
                elif label == 'wrong-reason':
                    tombstone['reason'] = 'other_reason'
                elif label == 'extra-field':
                    tombstone['unexpected'] = True
                else:
                    tombstone['stage'] = 'dynamic'
                write_json(run_dir / 'state.json', state_doc)
                self.assertError(
                    'MISSING_MATERIAL', attribution_store.current_materials,
                    run_dir, FINDING_ID)
                self.assertError(
                    'MISSING_MATERIAL', attribution_store.blind_bundle,
                    run_dir, FINDING_ID)


if __name__ == '__main__':
    unittest.main()

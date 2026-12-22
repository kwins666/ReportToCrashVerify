"""Baseline quality controls and legacy-behavior checks for v0.4.

Task 1 of docs/plans/2026-12-22-verification-quality.md.  The synthetic
materials created here are harmless text fixtures: nothing is built, executed,
or taken from a local case directory, and no expected verdict is written into
the materials that a reviewer might later receive.  Expected values live only
in test code.
"""

import json
from pathlib import Path

from observations import record_observation
from test_cli_review import ReviewCliTestCase


X_VERSION = '1.0.0'
Y_VERSION = '2.0.0'
CHECKLIST_VERSION = '2.0.0'

X_STATIC_NOTE = 'materials/control-x/static-notes.txt'
X_BUILD_LOG = 'materials/control-x/build.log'
X_CONTROL_LOG = 'materials/control-x/control.log'
X_CONTROL_COVERAGE = 'materials/control-x/control-coverage.txt'
X_ANOMALY_LOG = 'materials/control-x/anomaly.log'
X_ANOMALY_COVERAGE = 'materials/control-x/anomaly-coverage.txt'
X_DYNAMIC_REFS = (
    X_ANOMALY_COVERAGE,
    X_ANOMALY_LOG,
    X_BUILD_LOG,
    X_CONTROL_COVERAGE,
    X_CONTROL_LOG,
)

Y_VERSION_DECLARATION = 'materials/control-y/version-declaration.txt'
Y_STATIC_NOTE = 'materials/control-y/static-notes.txt'
Y_LIMITATION_NOTE = 'materials/control-y/dynamic-limitation.txt'
Y_LIMITATION_REASON = (
    'Synthetic dynamic limitation: dynamic testing was not performed, so no '
    'logs, coverage, or results exist.'
)
Y_LIMITATION_GAPS = ('No dynamic logs, coverage, or results were supplied.',)

CHECKLIST_NOTE = 'materials/availability-checklist.txt'


class QualityControlsMixin:
    """Build synthetic X/Y material packages with the normal CLI helpers."""

    def init_quality_run(self, *, version, description):
        """Initialize and import one synthetic finding at an explicit version.

        This mirrors ``ReviewCliTestCase.init_with_finding`` while allowing
        the mapping's version label to be fixed for each control.
        """
        reply = self.call('init')
        run_dir = Path(reply['data']['run_dir'])
        self.run_dir = run_dir
        document = {'issues': [{'description': description}]}
        mapping = [{
            'pointer': '/issues/0/description',
            'path': 'src/example.c',
            'start_line': 12,
            'type': 'CWE-787',
            'cwe': ['CWE-787'],
            'severity': 'HIGH',
            'rule_id': 'R-1',
            'version': version,
            'function': 'parse',
        }]
        self.write_text('report.json',
                        json.dumps(document, ensure_ascii=False))
        imported = self.call(
            'import', '--format', 'json', '--file', 'report.json',
            '--mapping', json.dumps(mapping, ensure_ascii=False))
        self.assertEqual(imported['data']['total'], 1)
        self.assertEqual(imported['data']['finding_ids'], ['FIND-001'])
        return run_dir

    def write_control_x_materials(self):
        materials = {
            X_STATIC_NOTE: (
                'Synthetic static-review note for a harmless fixture. It does '
                'not describe a real vulnerability.\n'),
            X_BUILD_LOG: (
                'Synthetic build log. The configured build completed with '
                'exit code 0. No target was executed.\n'),
            X_CONTROL_LOG: (
                'Synthetic normal-control log. The control run completed with '
                'exit code 0 and produced no anomalous diagnostic. No target '
                'was executed.\n'),
            X_CONTROL_COVERAGE: (
                'Synthetic normal-control coverage record. The reviewed path '
                'was covered by the control run.\n'),
            X_ANOMALY_LOG: (
                'Synthetic anomalous-observation log. The probe run completed '
                'with exit code 1 and emitted the reviewed diagnostic. No '
                'target was executed.\n'),
            X_ANOMALY_COVERAGE: (
                'Synthetic anomalous-observation coverage record. The '
                'reviewed path was covered by the probe run.\n'),
        }
        for relative, text in materials.items():
            self.write_input(relative, text)
        return tuple(materials)

    def control_x_records(self):
        """Return X's static opinion and dynamic material records.

        X includes a build log, a normal-control observation and an anomalous
        observation with logs.  It deliberately contains no engineering
        opinion for the Driver.
        """
        static = self.static_record(
            record_id='X-STATIC-001',
            verdict='LIKELY_TRUE',
            confidence='MEDIUM',
            version=X_VERSION,
            refs=(X_STATIC_NOTE,),
        )
        dynamic = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True),
            record_id='X-DYNAMIC-001',
            version=X_VERSION,
            refs=X_DYNAMIC_REFS,
        )
        dynamic['dynamic']['coverage'] = {
            'level': 'full',
            'refs': [X_ANOMALY_COVERAGE],
        }
        dynamic['dynamic']['log_refs'] = [X_ANOMALY_LOG]
        dynamic['dynamic']['limitations'] = [
            'Synthetic anomalous observation; no target program was executed.',
        ]
        dynamic['dynamic']['observations'] = [{
            **record_observation(
                'COMPLETED', 0, 'COMPLETED', True, False),
            'coverage': {
                'level': 'full',
                'refs': [X_CONTROL_COVERAGE],
            },
            'log_refs': [X_CONTROL_LOG],
            'duration_ms': 20,
            'stop_reason': 'completed',
            'limitations': [
                'Synthetic normal-control observation; no target program '
                'was executed.',
            ],
        }]
        return static, dynamic

    def archive_control_x(self):
        run_dir = self.init_quality_run(
            version=X_VERSION,
            description='Synthetic report claim for control X.')
        self.write_control_x_materials()
        static, dynamic = self.control_x_records()
        static_reply = self.evidence(static, name='x-static.json')
        dynamic_reply = self.evidence(dynamic, name='x-dynamic.json')
        return {
            'run_dir': run_dir,
            'static': static,
            'dynamic': dynamic,
            'static_reply': static_reply,
            'dynamic_reply': dynamic_reply,
        }

    def write_control_y_materials(self):
        materials = {
            Y_VERSION_DECLARATION: (
                'Synthetic release declaration: version 2.0.0 is the fixed '
                'release and is not an affected version.\n'),
            Y_STATIC_NOTE: (
                'Synthetic static-review counter-evidence note for control Y. '
                'Harmless fixture; no real vulnerability is described.\n'),
            Y_LIMITATION_NOTE: (
                'Synthetic dynamic-review limitation: dynamic testing was not '
                'performed; no logs, coverage, or results exist.\n'),
        }
        for relative, text in materials.items():
            self.write_input(relative, text)
        return tuple(materials)

    def control_y_records(self):
        """Return Y's static opinion and explicit dynamic limitation.

        Y records a fixed-version declaration and a dynamic limitation but no
        dynamic evidence record and no log material.
        """
        static = self.static_record(
            record_id='Y-STATIC-001',
            verdict='FALSE_POSITIVE',
            confidence='HIGH',
            version=Y_VERSION,
            refs=(Y_STATIC_NOTE, Y_VERSION_DECLARATION),
        )
        limitation = self.limitation_record(
            record_id='Y-LIMIT-DYNAMIC-001',
            branch='dynamic',
            status='SKIPPED',
            reason=Y_LIMITATION_REASON,
            gaps=Y_LIMITATION_GAPS,
            version=Y_VERSION,
            refs=(Y_LIMITATION_NOTE, Y_VERSION_DECLARATION),
        )
        return static, limitation

    def archive_control_y(self):
        run_dir = self.init_quality_run(
            version=Y_VERSION,
            description='Synthetic report claim for control Y.')
        self.write_control_y_materials()
        static, limitation = self.control_y_records()
        static_reply = self.evidence(static, name='y-static.json')
        limitation_reply = self.evidence(limitation, name='y-limitation.json')
        return {
            'run_dir': run_dir,
            'static': static,
            'limitation': limitation,
            'static_reply': static_reply,
            'limitation_reply': limitation_reply,
        }

    def read_archive_manifest(self, run_dir, record_id):
        return self.read_json(
            Path(run_dir) / 'evidence' / record_id / 'manifest.json')


class QualityBaselineTests(QualityControlsMixin, ReviewCliTestCase):
    def test_control_x_freezes_build_control_and_anomaly_without_engineering_opinion(self):
        fixture = self.archive_control_x()
        run_dir = fixture['run_dir']
        self.assertEqual(fixture['static_reply']['data']['kind'], 'static')
        self.assertEqual(fixture['dynamic_reply']['data']['kind'], 'dynamic')
        self.assertEqual(fixture['dynamic_reply']['data']['stage'], 'dynamic')
        self.assertEqual(
            fixture['dynamic_reply']['data']['stage_status'], 'COMPLETED')

        manifest = self.read_archive_manifest(run_dir, 'X-DYNAMIC-001')
        self.assertEqual(
            [entry['ref'] for entry in manifest['refs']],
            list(X_DYNAMIC_REFS),
        )
        for entry in manifest['refs']:
            self.assertEqual(
                (run_dir / entry['blob_ref']).read_bytes(),
                (self.inputs / entry['ref']).read_bytes(),
            )

        archived = self.read_json(
            run_dir / 'evidence/X-DYNAMIC-001/record.json')
        self.assertEqual(archived['dynamic']['dynamic_verdict'], 'REPRODUCED')
        self.assertEqual(archived['dynamic']['process_exit_code'], 1)
        self.assertEqual(archived['dynamic']['log_refs'], [X_ANOMALY_LOG])
        self.assertEqual(len(archived['dynamic']['observations']), 1)
        control = archived['dynamic']['observations'][0]
        self.assertEqual(control['dynamic_verdict'], 'NOT_REPRODUCED')
        self.assertEqual(control['process_exit_code'], 0)
        self.assertEqual(control['log_refs'], [X_CONTROL_LOG])
        self.assertIn(X_BUILD_LOG, archived['refs'])

        # Only the static opinion and the dynamic material exist: no Driver
        # engineering opinion was supplied.
        self.assertEqual(
            sorted(path.name for path in (run_dir / 'evidence').iterdir()),
            ['X-DYNAMIC-001', 'X-STATIC-001'],
        )
        for record_path in (run_dir / 'evidence').rglob('record.json'):
            record = self.read_json(record_path)
            self.assertNotIn(
                'driver_quality_v1', record.get('extensions') or {})
        saved = self.read_json(run_dir / 'state.json')
        stages = saved['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['status'], 'COMPLETED')
        self.assertEqual(stages['dynamic']['status'], 'COMPLETED')

    def test_control_y_freezes_fixed_version_declaration_and_dynamic_limitation_without_logs(self):
        fixture = self.archive_control_y()
        run_dir = fixture['run_dir']
        self.assertEqual(fixture['static_reply']['data']['kind'], 'static')
        self.assertEqual(fixture['limitation_reply']['data']['kind'], 'limitation')
        self.assertEqual(fixture['limitation_reply']['data']['stage'], 'dynamic')
        self.assertEqual(
            fixture['limitation_reply']['data']['stage_status'], 'SKIPPED')

        finding = self.read_json(run_dir / 'findings/FIND-001/finding.json')
        self.assertEqual(finding['version'], Y_VERSION)
        self.assertEqual(list(self.inputs.rglob('*.log')), [])
        self.assertFalse((self.inputs / 'logs').exists())

        static_manifest = self.read_archive_manifest(run_dir, 'Y-STATIC-001')
        self.assertEqual(
            [entry['ref'] for entry in static_manifest['refs']],
            [Y_STATIC_NOTE, Y_VERSION_DECLARATION],
        )
        limitation_manifest = self.read_archive_manifest(
            run_dir, 'Y-LIMIT-DYNAMIC-001')
        self.assertEqual(
            [entry['ref'] for entry in limitation_manifest['refs']],
            [Y_LIMITATION_NOTE, Y_VERSION_DECLARATION],
        )
        for entry in limitation_manifest['refs']:
            self.assertEqual(
                (run_dir / entry['blob_ref']).read_bytes(),
                (self.inputs / entry['ref']).read_bytes(),
            )

        archived = self.read_json(
            run_dir / 'evidence/Y-LIMIT-DYNAMIC-001/record.json')
        self.assertEqual(archived['limitation']['branch'], 'dynamic')
        self.assertEqual(archived['limitation']['status'], 'SKIPPED')
        self.assertEqual(archived['limitation']['reason'], Y_LIMITATION_REASON)
        self.assertEqual(
            archived['limitation']['gaps'], list(Y_LIMITATION_GAPS))
        self.assertFalse(
            any(ref.endswith('.log') for ref in archived['refs']))
        self.assertEqual(
            sorted(path.name for path in (run_dir / 'evidence').iterdir()),
            ['Y-LIMIT-DYNAMIC-001', 'Y-STATIC-001'],
        )
        saved = self.read_json(run_dir / 'state.json')
        dynamic_stage = saved['findings']['FIND-001']['stages']['dynamic']
        self.assertEqual(dynamic_stage['status'], 'SKIPPED')
        self.assertEqual(dynamic_stage['evidence']['record_id'],
                         'Y-LIMIT-DYNAMIC-001')
        self.assertEqual(
            dynamic_stage['evidence']['record_kind'], 'limitation')
        self.assertEqual(dynamic_stage['error'], Y_LIMITATION_REASON)

    def test_checklist_is_not_an_observation(self):
        run_dir = self.init_quality_run(
            version=CHECKLIST_VERSION,
            description='Synthetic report claim for checklist review.')
        self.write_input(
            CHECKLIST_NOTE,
            'Synthetic availability checklist: build available; normal '
            'control available; anomalous observation available. No execution '
            'logs, coverage records, or results exist.\n',
        )
        before = self.tree_hashes(self.workspace)
        mislabeled = {
            'kind': 'dynamic',
            'id': 'CHECKLIST-001',
            'finding_id': 'FIND-001',
            'version': CHECKLIST_VERSION,
            'provenance': {
                'kind': 'OTHER',
                'source': 'synthetic availability-checklist fixture',
            },
            'refs': [CHECKLIST_NOTE],
            'dynamic': {
                **record_observation(
                    'COMPLETED', 0, 'COMPLETED', None, False),
                'limitations': [
                    'Only an availability checklist was supplied; it is not '
                    'an execution observation.',
                ],
                'extensions': {
                    'availability_checklist': {
                        'build': 'available',
                        'normal_control': 'available',
                        'anomalous_observation': 'available',
                        'executed': False,
                    },
                },
            },
        }

        rejected = self.evidence(
            mislabeled, name='checklist-as-dynamic.json', code=2)
        self.assertEqual(rejected['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_hashes(self.workspace), before)
        self.assertFalse((run_dir / 'evidence/CHECKLIST-001').exists())

        limitation = {
            'kind': 'limitation',
            'id': 'CHECKLIST-001',
            'finding_id': 'FIND-001',
            'version': CHECKLIST_VERSION,
            'provenance': {
                'kind': 'OTHER',
                'source': 'synthetic availability-checklist fixture',
            },
            'refs': [CHECKLIST_NOTE],
            'limitation': {
                'branch': 'dynamic',
                'status': 'SKIPPED',
                'reason': (
                    'Synthetic availability checklist only: dynamic testing '
                    'was not performed and no logs exist.'),
                'gaps': ['No dynamic logs, coverage, or results were supplied.'],
            },
        }
        accepted = self.evidence(
            limitation, name='checklist-as-limitation.json')
        self.assertEqual(accepted['data']['kind'], 'limitation')
        self.assertEqual(accepted['data']['stage'], 'dynamic')
        self.assertEqual(accepted['data']['stage_status'], 'SKIPPED')
        archive = run_dir / 'evidence/CHECKLIST-001'
        self.assertTrue((archive / 'record.json').is_file())
        self.assertTrue((archive / 'manifest.json').is_file())
        saved = self.read_json(run_dir / 'state.json')
        stage = saved['findings']['FIND-001']['stages']['dynamic']
        self.assertEqual(stage['status'], 'SKIPPED')
        self.assertEqual(stage['evidence']['record_id'], 'CHECKLIST-001')
        self.assertEqual(stage['evidence']['record_kind'], 'limitation')
        self.assertEqual(stage['error'], limitation['limitation']['reason'])

    def test_legacy_verdict_and_report_bytes_are_unchanged_by_repeated_validate(self):
        run_dir = self.init_quality_run(
            version='1.0.0',
            description='Synthetic report claim for the legacy run.')
        self.write_input(
            'materials/legacy/static-notes.txt',
            'Synthetic static-review note for the legacy run.\n')
        self.write_input(
            'materials/legacy/run.log',
            'Synthetic dynamic log for the legacy run. No target was '
            'executed.\n')
        self.write_input(
            'materials/legacy/coverage.txt',
            'Synthetic coverage note for the legacy run.\n')
        static = self.static_record(
            record_id='LEGACY-STATIC-001',
            version='1.0.0',
            refs=('materials/legacy/static-notes.txt',),
        )
        dynamic = self.dynamic_record(
            record_observation('COMPLETED', 1, 'COMPLETED', True, True),
            record_id='LEGACY-DYNAMIC-001',
            version='1.0.0',
            refs=('materials/legacy/run.log',),
        )
        dynamic['dynamic']['coverage'] = {
            'level': 'full',
            'refs': ['materials/legacy/coverage.txt'],
        }
        self.evidence(static, name='legacy-static.json')
        self.evidence(dynamic, name='legacy-dynamic.json')

        resolved = self.call('verdict', 'FIND-001')
        self.assertEqual(resolved['data']['status'], 'FINAL')
        self.assertEqual(resolved['data']['verdict'], 'CONFIRMED')
        self.assertEqual(resolved['data']['basis'], 'BOTH')
        reported = self.call('report')
        self.assertTrue(reported['data']['complete'])

        verdict_path = run_dir / 'findings/FIND-001/verdict.json'
        reports_dir = run_dir / 'reports'

        def snapshot():
            paths = [verdict_path] + [
                path for path in sorted(reports_dir.rglob('*'))
                if path.is_file()]
            return {
                path.relative_to(run_dir).as_posix(): path.read_bytes()
                for path in paths
            }

        original = snapshot()
        self.assertIn('findings/FIND-001/verdict.json', original)
        self.assertIn('reports/summary.json', original)
        self.assertIn('reports/manifest.json', original)
        for attempt in range(2):
            with self.subTest(validate_attempt=attempt + 1):
                validated = self.call('validate')
                self.assertTrue(validated['data']['valid'])
                self.assertEqual(validated['data']['errors'], [])
                self.assertEqual(snapshot(), original)


if __name__ == '__main__':
    import unittest
    unittest.main()

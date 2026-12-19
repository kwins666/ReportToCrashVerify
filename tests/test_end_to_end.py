"""Synthetic offline end-to-end coverage for Task 9.

Nothing in this module starts a target, compiler, fuzzer, service or browser.
The evidence records below are explicit synthetic fixtures used to exercise
normalization, state checkpoints, recovery, verdict routing, gating and the
three rendered report formats.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path

import intake
import observations
import policy
import records
import report
import scheduler
import state
import verdict


SCRIPT_START = '<script type="application/json" data-rows>'
PRIMARY_IDS = ('FIND-001', 'FIND-003', 'FIND-004', 'FIND-005', 'FIND-007')
EXPECTED_IDS = (
    'FIND-001', 'FIND-002', 'FIND-003', 'FIND-004',
    'FIND-005', 'FIND-006', 'FIND-007',
)


def embedded_payload(document):
    start = document.index(SCRIPT_START) + len(SCRIPT_START)
    end = document.index('</script>', start)
    return json.loads(document[start:end])


def _rule(rule_id, cwe, kind):
    return {
        'id': rule_id,
        'defaultConfiguration': {'level': 'warning'},
        'properties': {
            'tags': ['security', 'external/cwe/' + cwe.lower()],
            'type': kind,
        },
    }


def _location(uri, line, function):
    return {
        'physicalLocation': {
            'artifactLocation': {'uri': uri},
            'region': {'startLine': line, 'startColumn': 3},
        },
        'logicalLocations': [{
            'fullyQualifiedName': function, 'kind': 'function',
        }],
        'message': {'text': 'synthetic call site'},
    }


def _result(text, rule_id, rule_index, locations):
    return {
        'ruleId': rule_id,
        'ruleIndex': rule_index,
        'messageId': 'M1',
        'level': 'error',
        'message': {'text': text},
        'locations': locations,
    }


def _sarif_document():
    text_a = 'Synthetic: heap overflow in parse_header'
    text_b = 'Synthetic: use-after-free in parse_record'
    text_c = 'Synthetic: unchecked index in read_entry'
    rules = [
        _rule('R1', 'CWE-787', 'heap-buffer-overflow'),
        _rule('R2', 'CWE-416', 'use-after-free'),
    ]
    results = [
        _result(text_a, 'R1', 0, [
            _location('src/parser.c', 42, 'parse_header')]),
        # Same exact message and complete identity: the one duplicate.
        _result(text_a, 'R1', 0, [
            _location('src/parser.c', 42, 'parse_header')]),
        _result(text_b, 'R2', 1, [
            _location('src/parser.c', 88, 'parse_record')]),
        _result(text_c, 'R1', 0, [
            _location('src/reader.c', 17, 'read_entry')]),
    ]
    return {
        'runs': [{'tool': {'driver': {'rules': rules}},
                  'results': results}],
    }


def _markdown_segments():
    hostile_title = (
        'Synthetic null dereference </script>'
        '<img src=x onerror=alert(1)>')
    hostile_text = (
        'Synthetic: null dereference in api_open </script>'
        '<img src=x onerror=alert(1)>')
    context = {
        'version': 'report-v1',
        'title': hostile_title,
        'classification': {
            'type': 'null-dereference',
            'cwe': ['CWE-476'],
            'rule_id': 'MD-R1',
            'severity': 'HIGH',
        },
        'locations': [{
            'path': 'src/api.c', 'function': 'api_open',
            'start_line': 12, 'start_column': 3,
            'end_line': 12, 'end_column': 9,
        }],
    }
    return [
        {'source_ref': 'report.md#L20-L24',
         'original_text': hostile_text, 'context': context},
        # Same text and complete identity from a different source span.
        {'source_ref': 'report.md#L40-L44',
         'original_text': hostile_text, 'context': context},
        {'source_ref': 'report.md#L60-L64',
         'original_text': 'Synthetic: integer overflow in limits_check',
         'context': {
             'version': 'report-v1',
             'title': 'Synthetic integer overflow in limits_check',
             'classification': {
                 'type': 'integer-overflow',
                 'cwe': ['CWE-190'],
                 'rule_id': 'MD-R2',
                 'severity': 'MEDIUM',
             },
             'locations': [{
                 'path': 'src/limits.c', 'function': 'limits_check',
                 'start_line': 55, 'start_column': 1,
                 'end_line': 55, 'end_column': 20,
             }],
         }},
    ]


def _normalized_findings():
    sarif = _sarif_document()
    segments = _markdown_segments()
    candidates = [intake.sarif_claim(sarif, 0, index, version='report-v1')
                  for index in range(4)]
    candidates.extend(
        intake.markdown_claim(segment, version='report-v1')
        for segment in segments)
    result = intake.normalize_claims(candidates)
    return sarif, segments, result


STATIC_SPECS = {
    'FIND-001': {
        'verdict': 'CONFIRMED', 'confidence': 'HIGH',
        'reason': 'Synthetic review: the header length reaches the copy '
                  'without a bounds check.',
        'supporting': ['The synthetic contract says the header length is '
                       'attacker-controlled.'],
        'counter': [],
        'unknown': ['Allocator rounding was not modelled in the synthetic '
                    'review.'],
    },
    'FIND-003': {
        'verdict': 'CONFIRMED', 'confidence': 'HIGH',
        'reason': 'Synthetic review: the freed object is read on the '
                  'synthetic error path.',
        'supporting': ['A synthetic ownership note describes the free '
                       'followed by a read.'],
        'counter': [],
        'unknown': ['The synthetic review has no runtime trace.'],
    },
    'FIND-004': {
        'verdict': 'LIKELY_TRUE', 'confidence': 'MEDIUM',
        'reason': 'Synthetic review: the read is suspicious but the caller '
                  'invariant is only partly modeled.',
        'supporting': ['The synthetic size arithmetic can wrap before the '
                       'copy.'],
        'counter': [],
        'unknown': ['The synthetic caller contract is incomplete.'],
    },
    'FIND-005': {
        'verdict': 'LIKELY_FALSE', 'confidence': 'MEDIUM',
        'reason': 'Synthetic review: the open path checks the pointer before '
                  'the reported dereference.',
        'supporting': [],
        'counter': ['A synthetic guard returns early when the pointer is '
                    'null.'],
        'unknown': ['The synthetic fallback branch was not reviewed.'],
    },
    'FIND-007': {
        'verdict': 'FALSE_POSITIVE', 'confidence': 'HIGH',
        'reason': 'Synthetic review: a clamp prevents the reported integer '
                  'overflow.',
        'supporting': [],
        'counter': ['A synthetic bounds clamp keeps the length in range.'],
        'unknown': [],
    },
}

DYNAMIC_SPECS = {
    # Covered true + related anomaly -> REPRODUCED.
    'FIND-001': {'exit_code': 1, 'covered': True, 'related': True,
                 'duration_ms': 1250},
    # Conflicting observation: related anomaly but reliable non-coverage.
    'FIND-003': {'exit_code': 0, 'covered': False, 'related': True,
                 'duration_ms': 500},
    'FIND-004': {'exit_code': 0, 'covered': True, 'related': False,
                 'duration_ms': 700},
    'FIND-005': {'exit_code': 0, 'covered': False, 'related': False,
                 'duration_ms': 400},
    'FIND-007': {'exit_code': 0, 'covered': True, 'related': False,
                 'duration_ms': 350},
}


def _entry(prefix, index, statement, reference):
    return {
        'id': f'{prefix}-{index}', 'kind': 'FACT',
        'statement': statement, 'refs': [reference],
        'limitations': [],
    }


def _static_document(finding_id, spec, reference):
    supporting = [_entry('support', index, statement, reference)
                  for index, statement in enumerate(spec['supporting'], 1)]
    counter = [_entry('counter', index, statement, reference)
               for index, statement in enumerate(spec['counter'], 1)]
    unknown = [_entry('unknown', index, statement, reference)
               for index, statement in enumerate(spec['unknown'], 1)]
    return {
        'id': f'static-{finding_id}',
        'finding_id': finding_id,
        'version': 'report-v1',
        'provenance': {
            'kind': 'STATIC_REVIEW',
            'source': 'synthetic-independent-static-review',
        },
        'refs': [f'findings/{finding_id}/static/result.json', reference],
        'static': {
            'verdict': spec['verdict'],
            'confidence': spec['confidence'],
            'reason': spec['reason'],
            'supporting': supporting,
            'counter': counter,
            'unknown': unknown,
            'levels': ['L1'],
            'limitations': [
                'Synthetic static review only; no real source was read.'],
        },
    }


def _dynamic_document(finding_id, observation, log_ref, duration_ms):
    coverage = ('full' if observation['covered'] is True else
                'uncovered' if observation['covered'] is False else 'unknown')
    return {
        'id': f'dynamic-{finding_id}',
        'finding_id': finding_id,
        'version': 'report-v1',
        'provenance': {
            'kind': 'DYNAMIC_TEST',
            'source': 'synthetic-approved-test-record',
        },
        'refs': [f'findings/{finding_id}/dynamic/result.json', log_ref],
        'dynamic': dict(
            observation,
            coverage={'level': coverage,
                      'refs': [log_ref],
                      'details': {'note': 'synthetic coverage summary'}},
            duration_ms=duration_ms,
            stop_reason='COMPLETED',
            log_refs=[log_ref],
            limitations=[
                'Synthetic test record; no target program was executed.'],
            environment={
                'isolation': 'specified_isolated', 'network': 'disabled'},
            configuration={
                'sanitizers': ['ASan', 'UBSan'], 'timeout_seconds': 120},
        ),
    }


def _assessment(observation):
    assessment = {
        'verdict': observation['dynamic_verdict'],
        'evidence_conflict': observation['evidence_conflict'],
    }
    if observation['evidence_conflict']:
        assessment['review_reasons'] = ['EVIDENCE_CONFLICT']
    return assessment


def _display_rows(findings, verdict_docs, static_docs, dynamic_docs,
                  log_refs):
    rows = []
    rows_by_id = {}
    for finding in findings:
        finding_id = finding['id']
        if finding_id not in PRIMARY_IDS:
            continue
        static_doc = static_docs[finding_id]
        dynamic_doc = dynamic_docs[finding_id]
        verdict_doc = verdict_docs[finding_id]
        rows_by_id[finding_id] = {
            'id': finding_id,
            'title': finding['title'],
            'description': finding['description'],
            'source': finding['source'],
            'source_ref': finding['source_ref'],
            'version': finding['version'],
            'readiness': finding['readiness'],
            'classification': copy.deepcopy(finding['classification']),
            'locations': copy.deepcopy(finding['locations']),
            'duplicate_of': None,
            'final_verdict': verdict_doc['verdict'],
            'confirmation_type': verdict_doc['basis'],
            'basis': verdict_doc['basis'],
            'confidence': verdict_doc['confidence'],
            'static_verdict': verdict_doc['static_verdict'],
            'dynamic_verdict': verdict_doc['dynamic_verdict'],
            'evidence_conflict': verdict_doc['evidence_conflict'],
            'review_reasons': list(verdict_doc.get('review_reasons', [])),
            'missing_info': list(verdict_doc.get('missing_info', [])),
            'reason': verdict_doc.get('reason', ''),
            'static_status': 'COMPLETED',
            'dynamic_status': 'COMPLETED',
            'static_reason': static_doc['static']['reason'],
            'supporting': [entry['statement']
                           for entry in static_doc['static']['supporting']],
            'counter': [entry['statement']
                        for entry in static_doc['static']['counter']],
            'unknowns': [entry['statement']
                         for entry in static_doc['static']['unknown']],
            'limitations': (
                list(static_doc['static'].get('limitations', []))
                + list(dynamic_doc['dynamic'].get('limitations', []))),
            'evidence_refs': [f'findings/{finding_id}/static/result.json',
                              f'findings/{finding_id}/dynamic/result.json',
                              f'findings/{finding_id}/verdict.json'],
            'log_refs': [log_refs[finding_id]],
        }
    for finding in findings:
        if finding.get('duplicate_of') is None:
            continue
        primary_id = finding['duplicate_of']
        primary = copy.deepcopy(rows_by_id[primary_id])
        primary['id'] = finding['id']
        primary['source_ref'] = finding['source_ref']
        primary['duplicate_of'] = primary_id
        rows_by_id[finding['id']] = primary
    for finding in findings:
        rows.append(rows_by_id[finding['id']])
    return rows, rows_by_id


class OfflinePipelineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_synthetic_sarif_markdown_pipeline_recovery_reports_and_offline_ui(self):
        sarif, segments, intake_result = _normalized_findings()
        findings = intake_result.findings
        self.assertEqual(intake_result.unresolved, [])
        self.assertEqual([finding['id'] for finding in findings],
                         list(EXPECTED_IDS))
        self.assertEqual(
            [finding['duplicate_of'] for finding in findings],
            [None, 'FIND-001', None, None, None, 'FIND-005', None],
        )
        self.assertEqual([finding['source'] for finding in findings],
                         ['SARIF', 'SARIF', 'SARIF', 'SARIF', 'MARKDOWN',
                          'MARKDOWN', 'MARKDOWN'])
        for finding in findings:
            self.assertIsNone(intake.validate_document('finding', finding))
        self.assertEqual([row['id'] for row in records.restore(findings)],
                         list(EXPECTED_IDS))
        findings_by_id = {finding['id']: finding for finding in findings}

        # Synthetic environmental metadata used in the report and fingerprint.
        environment = {
            'mode': 'AUTO',
            'isolation': 'specified_isolated',
            'network': 'disabled',
            'sanitizers': ['ASan', 'UBSan'],
            'synthetic': True,
        }
        fingerprint = state.fingerprint(
            input_report_digest=state.digest_value(
                {'sarif': sarif, 'markdown': segments}),
            source_revision='synthetic-source-v1',
            working_tree_digest=state.digest_value({'tracked': 'synthetic'}),
            build_config_digest=state.digest_value(
                {'build': 'synthetic-cmake-release'}),
            environment_digest=state.digest_value(environment),
            skill_version='1.0.0',
            config_version='config-v1',
        )
        run = state.create_run(
            self.root, timestamp='20261219-180000', fingerprint=fingerprint)
        run_dir = Path(run['run_dir'])
        state_path = Path(run['state_path'])
        work_state = run['state']
        for finding_id in PRIMARY_IDS:
            state.add_finding(work_state, finding_id, path=state_path)
        self.assertEqual(set(work_state['findings']), set(PRIMARY_IDS))
        state.validate_state(work_state)

        # Immutable inputs and run metadata live under the run, as in design 6.
        state.save(run_dir / 'input' / 'report.sarif.json', sarif)
        (run_dir / 'input' / 'report.md').write_text(
            '# Synthetic report\n\nThis file exists only for an offline '
            'synthetic fixture.\n', encoding='utf-8')
        state.save(run_dir / 'manifest.json', {
            'run_id': run['run_id'],
            'synthetic': True,
            'report_version': 'report-v1',
            'source_revision': 'synthetic-source-v1',
            'inputs': ['input/report.sarif.json', 'input/report.md'],
        })
        state.save(run_dir / 'environment.json', environment)

        # The host is never auto-allowed, and the gate is not truthiness.
        host_gate = policy.execution_gate({
            'mode': 'AUTO', 'environment': 'host', 'authorized': False,
            'isolation_verified': True, 'test_available': True,
            'service_required': False, 'service_available': None,
        })
        self.assertEqual(host_gate['decision'], policy.NEED_AUTHORIZATION)
        self.assertEqual(host_gate['reason'],
                         policy.HOST_AUTHORIZATION_REQUIRED)
        self.assertNotEqual(host_gate['decision'], policy.ALLOW)
        allow_gate = policy.execution_gate({
            'mode': 'AUTO',
            'environment': 'specified_isolated',
            'authorized': False,
            'isolation_verified': True,
            'test_available': True,
            'service_required': False,
            'service_available': None,
        })
        self.assertEqual(allow_gate, {
            'decision': policy.ALLOW,
            'reason': policy.USER_SPECIFIED_ISOLATED,
        })
        gates = {finding_id: allow_gate for finding_id in PRIMARY_IDS}
        all_jobs = scheduler.jobs_for_state(work_state,
                                            gate_decisions=gates)
        self.assertTrue({'static', 'build', 'test'}
                        <= {job['kind'] for job in all_jobs})
        withheld = scheduler.jobs_for_state(
            work_state,
            gate_decisions={**gates, 'FIND-003': host_gate})
        self.assertFalse(any(
            job['finding_id'] == 'FIND-003'
            and job['kind'] in {'build', 'test'}
            for job in withheld))
        planned = scheduler.schedule(work_state, gate_decisions=gates)
        self.assertEqual(set(planned), {'start', 'rotation', 'limits'})
        self.assertTrue(planned['start'])
        self.assertEqual(scheduler.next_action(
            'PENDING', 'PENDING', False, 0), 'WAIT')

        # Materialize synthetic evidence and logs, then validate the schemas.
        static_docs = {}
        dynamic_docs = {}
        observations_by_id = {}
        assessments = {}
        log_refs = {}
        static_refs = {}
        dynamic_refs = {}
        durations = {}
        for finding_id in PRIMARY_IDS:
            finding = findings_by_id[finding_id]
            state.save(run_dir / 'findings' / finding_id / 'finding.json',
                       finding)
            static_ref = f'findings/{finding_id}/static/result.json'
            dynamic_ref = f'findings/{finding_id}/dynamic/result.json'
            log_ref = f'logs/{finding_id}-test.log'
            static_doc = _static_document(
                finding_id, STATIC_SPECS[finding_id],
                'report.md#L1-L4')
            spec = DYNAMIC_SPECS[finding_id]
            observation = observations.record_observation(
                'COMPLETED', spec['exit_code'], 'COMPLETED',
                spec['covered'], spec['related'])
            dynamic_doc = _dynamic_document(
                finding_id, observation, log_ref, spec['duration_ms'])
            self.assertIsNone(
                intake.validate_document('evidence', static_doc))
            self.assertIsNone(
                intake.validate_document('evidence', dynamic_doc))
            state.save(run_dir / static_ref, static_doc)
            state.save(run_dir / dynamic_ref, dynamic_doc)
            (run_dir / log_ref).write_text(
                'SYNTHETIC TEST LOG ONLY\n'
                f'finding: {finding_id}\n'
                'No target program was executed and no raw log is included.\n',
                encoding='utf-8')
            static_docs[finding_id] = static_doc
            dynamic_docs[finding_id] = dynamic_doc
            observations_by_id[finding_id] = observation
            assessments[finding_id] = _assessment(observation)
            log_refs[finding_id] = log_ref
            static_refs[finding_id] = static_ref
            dynamic_refs[finding_id] = dynamic_ref
            durations[finding_id] = spec['duration_ms']
        self.assertTrue(
            observations_by_id['FIND-003']['evidence_conflict'])
        self.assertEqual(observations_by_id['FIND-003']['dynamic_verdict'],
                         'INCONCLUSIVE')
        self.assertEqual(observations_by_id['FIND-001']['dynamic_verdict'],
                         'REPRODUCED')

        # Complete static stages. The dynamic work is still ready and undone.
        for finding_id in PRIMARY_IDS:
            state.begin_stage(work_state, finding_id, 'static',
                              path=state_path)
            state.complete_stage(
                work_state, finding_id, 'static',
                refs=[f'findings/{finding_id}/finding.json',
                      static_refs[finding_id]],
                path=state_path)
        ready = state.ready_actions(work_state)
        self.assertEqual({stage for _, stage in ready}, {'dynamic'})
        self.assertEqual({finding_id for finding_id, _ in ready},
                         set(PRIMARY_IDS))
        self.assertTrue(state.stage_is_reusable(
            work_state, run_dir, 'FIND-001', 'static'))

        # Interrupt a RUNNING dynamic stage, reload from disk, and recover.
        state.begin_stage(work_state, 'FIND-003', 'dynamic',
                          path=state_path)
        loaded = state.load_state(state_path)
        self.assertEqual(
            loaded['findings']['FIND-003']['stages']['dynamic']['status'],
            'RUNNING')
        state.recover(loaded, path=state_path)
        state.recover(loaded, path=state_path)
        self.assertEqual(
            loaded['findings']['FIND-003']['stages']['dynamic']['status'],
            'INTERRUPTED')
        for finding_id in PRIMARY_IDS:
            self.assertEqual(
                loaded['findings'][finding_id]['stages']['static']['status'],
                'COMPLETED')
        self.assertTrue(state.stage_is_current(
            loaded, 'FIND-003', 'static'))
        self.assertFalse(state.stage_is_current(
            loaded, 'FIND-003', 'dynamic'))
        ready = state.ready_actions(loaded)
        self.assertEqual({stage for _, stage in ready}, {'dynamic'})
        self.assertIn(('FIND-003', 'dynamic'), ready)
        work_state = loaded

        # Complete every dynamic stage. Recovery did not reset its attempt
        # counter or discard the static evidence produced before interruption.
        for finding_id in PRIMARY_IDS:
            state.begin_stage(work_state, finding_id, 'dynamic',
                              path=state_path)
            state.complete_stage(
                work_state, finding_id, 'dynamic',
                refs=[dynamic_refs[finding_id], log_refs[finding_id]],
                path=state_path)
        self.assertGreaterEqual(
            work_state['findings']['FIND-003']['stages']['dynamic']
            ['attempt'], 2)
        self.assertTrue(state.stage_is_reusable(
            work_state, run_dir, 'FIND-003', 'dynamic'))
        ready = state.ready_actions(work_state)
        self.assertEqual({stage for _, stage in ready}, {'judge'})

        # A shared budget ledger counts retry/interruption records without
        # resetting earlier charges or double-charging an identical record.
        ledger = policy.BudgetLedger()
        first_charge = ledger.charge('FIND-001:test:attempt-1',
                                      durations['FIND-001'])
        ledger.charge('FIND-003:test:interrupted-attempt',
                      durations['FIND-003'])
        charged_again = ledger.charge('FIND-003:test:retry-attempt',
                                      durations['FIND-003'])
        self.assertEqual(charged_again, durations['FIND-001']
                         + 2 * durations['FIND-003'])
        self.assertEqual(ledger.charge('FIND-001:test:attempt-1',
                                       durations['FIND-001']), charged_again)
        restored_ledger = policy.BudgetLedger.from_snapshot(
            ledger.snapshot())
        self.assertEqual(restored_ledger.total, charged_again)
        self.assertNotEqual(first_charge, 0)

        # Resolve each primary verdict from explicit assessments. The conflict
        # needs the one permitted independent review and is never confirmed.
        verdict_docs = {}
        for finding_id in PRIMARY_IDS:
            static_verdict = STATIC_SPECS[finding_id]['verdict']
            assessment = assessments[finding_id]
            gaps = (['Reliable non-coverage conflicts with the related '
                     'anomaly claim.']
                    if observation_conflict(assessment) else [])
            if finding_id == 'FIND-003':
                self.assertEqual(
                    scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                          assessment=assessment), 'REVIEW')
                self.assertEqual(
                    scheduler.next_action('COMPLETED', 'COMPLETED', False, 1,
                                          assessment=assessment),
                    'INCONCLUSIVE')
                first = scheduler.final_decision(
                    static_verdict, assessment, reviews=0, missing_info=gaps)
                self.assertEqual(first['verdict'], 'REVIEW')
                self.assertTrue(first['review_required'])
                final = scheduler.final_decision(
                    static_verdict, assessment, reviews=1,
                    missing_info=first['missing_info'])
                self.assertEqual(final['verdict'], 'INCONCLUSIVE')
                self.assertEqual(final['basis'], 'NONE')
                self.assertFalse(final['review_required'])
                self.assertEqual(final['review_reasons'],
                                 ['EVIDENCE_CONFLICT'])
                self.assertIsInstance(final['review_reasons'], list)
            else:
                self.assertEqual(
                    scheduler.next_action('COMPLETED', 'COMPLETED', False, 0,
                                          assessment=assessment), 'DECIDE')
                final = scheduler.final_decision(
                    static_verdict, assessment, reviews=0, missing_info=gaps)
                self.assertFalse(final['review_required'])
            self.assertEqual(
                verdict.decide('FALSE_POSITIVE', 'REPRODUCED'),
                ('REVIEW', 'NONE'))
            verdict_doc = {
                'finding_id': finding_id,
                'version': 'report-v1',
                'verdict': final['verdict'],
                'basis': final['basis'],
                'confidence': STATIC_SPECS[finding_id]['confidence'],
                'static_verdict': static_verdict,
                'dynamic_verdict': observations_by_id[finding_id]
                ['dynamic_verdict'],
                'evidence_conflict': observations_by_id[finding_id]
                ['evidence_conflict'],
                'review_required': final['review_required'],
                'review_reasons': list(final['review_reasons']),
                'missing_info': list(final['missing_info']),
                'reason': ('Independent review left the conflict unresolved.'
                           if finding_id == 'FIND-003'
                           else 'Synthetic rule decision from recorded '
                                'evidence.'),
                'refs': [
                    f'findings/{finding_id}/verdict.json',
                    static_refs[finding_id],
                    dynamic_refs[finding_id],
                ],
            }
            self.assertFalse(verdict_doc['review_required'])
            self.assertIsNone(intake.validate_verdict(verdict_doc))
            state.save(run_dir / f'findings/{finding_id}/verdict.json',
                       verdict_doc)
            verdict_docs[finding_id] = verdict_doc
            state.begin_stage(work_state, finding_id, 'judge',
                              path=state_path)
            state.complete_stage(
                work_state, finding_id, 'judge',
                refs=[f'findings/{finding_id}/verdict.json',
                      static_refs[finding_id], dynamic_refs[finding_id]],
                path=state_path)
        self.assertEqual(verdict_docs['FIND-001']['verdict'], 'CONFIRMED')
        self.assertEqual(verdict_docs['FIND-001']['basis'], 'BOTH')
        self.assertEqual(verdict_docs['FIND-003']['verdict'], 'INCONCLUSIVE')
        self.assertNotEqual(verdict_docs['FIND-003']['verdict'], 'CONFIRMED')
        self.assertEqual(verdict_docs['FIND-004']['verdict'], 'LIKELY_TRUE')
        self.assertEqual(verdict_docs['FIND-005']['verdict'], 'LIKELY_FALSE')
        self.assertEqual(verdict_docs['FIND-007']['verdict'], 'FALSE_POSITIVE')
        ready = state.ready_actions(work_state)
        self.assertEqual({stage for _, stage in ready}, {'report'})

        # Build complete public display rows and render all three views from
        # the same payload. Metadata is deliberately supplied here.
        rows, rows_by_id = _display_rows(
            findings, verdict_docs, static_docs, dynamic_docs, log_refs)
        metadata = {
            'report_version': 'report-v1',
            'skill_version': '1.0.0',
            'environment': environment,
            'elapsed_seconds': 456,
            'synthetic': True,
        }
        default_out = report.render(rows)
        default_payload = json.loads(default_out['json'])
        self.assertEqual(set(default_payload), {'summary', 'rows'})
        out = report.render(rows, metadata=metadata)
        payload = json.loads(out['json'])
        self.assertEqual(set(payload), {'summary', 'rows', 'metadata'})
        expected_summary = {
            'total_records': 7,
            'unique_primaries': 5,
            'duplicates': 2,
            'incomplete': 0,
            'verdict_distribution': {
                'CONFIRMED': 1, 'LIKELY_TRUE': 1, 'INCONCLUSIVE': 1,
                'LIKELY_FALSE': 1, 'FALSE_POSITIVE': 1,
            },
            'confirmation_types': {
                'STATIC_ONLY': 0, 'DYNAMIC_ONLY': 0, 'BOTH': 1, 'NONE': 4,
            },
        }
        self.assertEqual(payload['summary'], expected_summary)
        self.assertEqual(payload['rows'], rows)
        self.assertEqual(payload['metadata'], metadata)
        self.assertEqual([row['id'] for row in payload['rows']],
                         list(EXPECTED_IDS))
        self.assertEqual([row['duplicate_of'] for row in payload['rows']],
                         [None, 'FIND-001', None, None, None, 'FIND-005',
                          None])
        # Duplicate verdicts are present in the row but never double-counted.
        self.assertEqual(payload['rows'][1]['final_verdict'], 'CONFIRMED')
        self.assertEqual(payload['rows'][5]['duplicate_of'], 'FIND-005')
        self.assertEqual(payload['summary']['verdict_distribution']['CONFIRMED'],
                         1)
        self.assertEqual(embedded_payload(out['html']), payload)

        markdown = out['md']
        for line in ('- Total records: 7', '- Unique primaries: 5',
                     '- Duplicates: 2', '- Incomplete: 0',
                     '- CONFIRMED: 1', '- LIKELY_TRUE: 1',
                     '- INCONCLUSIVE: 1', '- LIKELY_FALSE: 1',
                     '- FALSE_POSITIVE: 1', '- BOTH: 1', '- NONE: 4',
                     '## Metadata', '| Total records | 7 |',
                     '| CONFIRMED | 1 |'):
            self.assertIn(line, markdown)
        for finding_id in EXPECTED_IDS:
            self.assertIn(finding_id, markdown)
            self.assertIn(finding_id, out['html'])
        self.assertNotIn('<img', markdown)
        self.assertNotIn('</script>', markdown)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', markdown)
        self.assertIn('&lt;/script&gt;', markdown)
        self.assertIn('report-v1', markdown)

        document = out['html']
        for marker in ('<h1>Evidence summary</h1>',
                       '<th scope="row">Total records</th><td>7</td>',
                       '<th scope="row">Unique primaries</th><td>5</td>',
                       '<th scope="row">Duplicates</th><td>2</td>',
                       '<th scope="row">Incomplete</th><td>0</td>',
                       '<h2>Metadata</h2>', 'Final verdict distribution',
                       'Confirmation types', 'Records'):
            self.assertIn(marker, document)
        self.assertEqual(document.count('<script'), 2)
        self.assertEqual(document.count('</script>'), 2)
        self.assertEqual(document.count('data-rows'), 1)
        self.assertNotIn('<!--DATA-->', document)
        self.assertNotIn('<img', document)
        self.assertNotIn('</script><img', document)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', document)
        self.assertIn('&lt;/script&gt;', document)
        for forbidden in ('<link', '<iframe', '<object', '<embed', '@import',
                          'http://', 'https://', 'fetch(', 'XMLHttpRequest',
                          'WebSocket', 'sendBeacon', 'innerHTML', 'eval(',
                          'new Function'):
            self.assertNotIn(forbidden, document)
        for hook in ('id="filter-verdict"', 'id="filter-confirmation"',
                     'id="filter-confidence"', 'id="filter-category"',
                     'id="search-input"', 'id="sort-key"',
                     'id="sort-direction"', 'id="export-json"',
                     'id="reset-filters"', 'id="detail-panel"',
                     'id="records-body"', 'id="result-count"',
                     'textContent', 'reference_closure_ids',
                     'original_summary_preserved', 'URL.createObjectURL'):
            self.assertIn(hook, document)
        # The filter options are derived from classification.type even though
        # the display rows do not carry a top-level type/category field.
        for category in ('heap-buffer-overflow', 'use-after-free',
                         'null-dereference', 'integer-overflow'):
            self.assertIn(f'value="{category}"', document)

        # Write all three summaries and each single-finding Markdown view.
        report_dir = run_dir / 'reports'
        (report_dir / 'summary.json').write_text(out['json'],
                                                  encoding='utf-8')
        (report_dir / 'summary.md').write_text(out['md'], encoding='utf-8')
        (report_dir / 'summary.html').write_text(out['html'],
                                                  encoding='utf-8')
        for finding_id in EXPECTED_IDS:
            finding_report = run_dir / 'findings' / finding_id / 'report.md'
            finding_report.parent.mkdir(parents=True, exist_ok=True)
            finding_report.write_text(
                report.render_finding(rows_by_id[finding_id]),
                encoding='utf-8')
        for finding_id in PRIMARY_IDS:
            state.begin_stage(work_state, finding_id, 'report',
                              path=state_path)
            state.complete_stage(
                work_state, finding_id, 'report',
                refs=[f'findings/{finding_id}/report.md',
                      'reports/summary.json', 'reports/summary.md',
                      'reports/summary.html'],
                path=state_path)
        self.assertEqual(state.ready_actions(work_state), [])
        for finding_id in PRIMARY_IDS:
            for stage in state.STAGES:
                self.assertTrue(state.stage_is_reusable(
                    work_state, run_dir, finding_id, stage))
        state.validate_state(work_state)

        # Rerender only: report scope is reset and regenerated; static,
        # dynamic and judge evidence remain byte-for-byte equal and reusable.
        before = {
            stage: copy.deepcopy(
                work_state['findings']['FIND-001']['stages'][stage])
            for stage in ('static', 'dynamic', 'judge')
        }
        report_stage = copy.deepcopy(
            work_state['findings']['FIND-001']['stages']['report'])
        state.rerun(work_state, 'FIND-001', 'report', path=state_path)
        for stage in ('static', 'dynamic', 'judge'):
            self.assertEqual(
                work_state['findings']['FIND-001']['stages'][stage],
                before[stage])
        self.assertEqual(
            work_state['findings']['FIND-001']['stages']['report']['status'],
            'PENDING')
        self.assertFalse(state.stage_is_current(
            work_state, 'FIND-001', 'report'))
        self.assertTrue(state.stage_is_current(
            work_state, 'FIND-001', 'judge'))
        self.assertEqual(state.ready_actions(work_state),
                         [('FIND-001', 'report')])
        rerendered = report.render(rows, metadata=metadata)
        self.assertEqual(rerendered, out)
        state.complete_stage(
            work_state, 'FIND-001', 'report',
            refs=['findings/FIND-001/report.md',
                  'reports/summary.json', 'reports/summary.md',
                  'reports/summary.html'],
            path=state_path)
        self.assertGreater(
            work_state['findings']['FIND-001']['stages']['report']
            ['evidence_version'],
            report_stage['evidence_version'])
        self.assertEqual(state.ready_actions(work_state), [])
        self.assertTrue(state.stage_is_reusable(
            work_state, run_dir, 'FIND-001', 'static'))
        state.validate_state(work_state)

        # The persisted report files are the same bytes that were validated.
        self.assertEqual(
            (report_dir / 'summary.html').read_text(encoding='utf-8'),
            out['html'])
        self.assertEqual(
            json.loads((report_dir / 'summary.json').read_text('utf-8')),
            payload)


def observation_conflict(assessment):
    """Read the explicit conflict flag without inferring from strings."""
    return assessment['evidence_conflict'] is True


class ReviewExampleTests(unittest.TestCase):
    def test_example_rows_are_synthetic_public_and_render_from_one_payload(self):
        rows = json.loads(
            (Path(__file__).resolve().parent.parent / 'examples' /
             'review.json').read_text('utf-8'))
        self.assertGreaterEqual(len(rows), 3)
        self.assertLessEqual(len(rows), 5)
        self.assertEqual([row['id'] for row in rows],
                         ['FIND-001', 'FIND-002', 'FIND-003', 'FIND-004',
                          'FIND-005'])
        self.assertTrue(all(row.get('synthetic') is True for row in rows))
        self.assertTrue(all(row['title'].startswith('[SYNTHETIC]')
                            for row in rows))
        self.assertTrue(any(row.get('duplicate_of') for row in rows))
        self.assertEqual(rows[4]['duplicate_of'], 'FIND-001')
        self.assertEqual(rows[4]['evidence_refs'], rows[0]['evidence_refs'])
        for row in rows:
            for raw_log_key in ('log', 'logs', 'raw_log', 'stdout', 'stderr',
                                'trace', 'traceback'):
                self.assertNotIn(raw_log_key, row)
            self.assertNotIn('SECRET', json.dumps(row))
        self.assertEqual({row['confidence'] for row in rows},
                         {'HIGH', 'MEDIUM', 'LOW'})
        self.assertTrue(any(row.get('evidence_conflict') for row in rows))
        self.assertTrue(all(row.get('limitations') for row in rows))
        self.assertTrue(all('supporting' in row and 'counter' in row
                            for row in rows))

        out = report.render(rows)
        payload = json.loads(out['json'])
        self.assertEqual(set(payload), {'summary', 'rows'})
        self.assertEqual(payload['rows'], rows)
        self.assertEqual(payload['summary']['total_records'], 5)
        self.assertEqual(payload['summary']['unique_primaries'], 4)
        self.assertEqual(payload['summary']['duplicates'], 1)
        self.assertEqual(payload['summary']['incomplete'], 0)
        self.assertEqual(payload['summary']['verdict_distribution'], {
            'CONFIRMED': 1, 'LIKELY_TRUE': 1, 'INCONCLUSIVE': 1,
            'LIKELY_FALSE': 1, 'FALSE_POSITIVE': 0,
        })
        self.assertEqual(payload['summary']['confirmation_types'], {
            'STATIC_ONLY': 0, 'DYNAMIC_ONLY': 0, 'BOTH': 1, 'NONE': 3,
        })
        self.assertEqual(embedded_payload(out['html']), payload)
        for name in ('md', 'html'):
            for finding_id in ('FIND-001', 'FIND-005'):
                self.assertIn(finding_id, out[name])
        self.assertNotIn('<script>', out['md'])
        self.assertEqual(out['html'].count('<script'), 2)
        self.assertEqual(out['html'].count('data-rows'), 1)


if __name__ == '__main__':
    unittest.main()

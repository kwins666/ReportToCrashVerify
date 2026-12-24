"""Synthetic, isolated pilots for the v0.2 Skill-led offline CLI.

Every CLI call is a real subprocess against a temporary HOME and a temporary
copy of the harmless synthetic project.  Only the synthetic project, four
reports, their role-extracted mappings and archived-evidence inputs are copied
into each sandbox; the private expectations and scorer stay outside it.
Nothing is built, executed, fuzzed, installed into the real HOME/DSH, or sent
over the network.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
PILOT = REPO / 'tests/pilot'
RTC = REPO / 'skills/report-to-crash-verify/scripts/rtc.py'
EXPECTED_PATH = PILOT / 'expected/verdicts.json'
EVALUATE_PATH = PILOT / 'evaluate.py'
FORMATS = ('markdown', 'json', 'text', 'sarif')
FULL_FORMATS = ('markdown', 'json', 'text')
REPORT_FILE = {
    'markdown': 'report.md',
    'json': 'report.json',
    'text': 'report.txt',
    'sarif': 'report.sarif',
}
MAPPING_FILE = {
    'markdown': 'markdown.mapping.json',
    'json': 'json.mapping.json',
    'text': 'text.mapping.json',
}


def _load_evaluate():
    spec = importlib.util.spec_from_file_location(
        'rtc_pilot_evaluate', EVALUATE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


evaluate = _load_evaluate()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    snapshot = {}
    for path in sorted(Path(root).rglob('*')):
        if not path.is_file() or path.is_symlink():
            continue
        snapshot[path.relative_to(root).as_posix()] = _sha256(path.read_bytes())
    return snapshot


class PilotSandbox:
    """One isolated temp HOME/project with real rtc subprocess calls."""

    def __init__(self, root: Path, name: str):
        self.name = name
        self.root = root / name
        self.home = self.root / 'home'
        self.home.mkdir(parents=True)
        self.project = self.root / 'project'
        shutil.copytree(PILOT / 'project', self.project)
        self.inputs = self.root / 'inputs'
        shutil.copytree(PILOT / 'reports', self.inputs / 'reports')
        shutil.copytree(PILOT / 'mappings', self.inputs / 'mappings')
        shutil.copytree(PILOT / 'evidence', self.inputs / 'evidence')
        self.fakebin = self.root / 'fakebin'
        self.fakebin.mkdir()
        self.command_log = self.root / 'unintended-commands.log'
        curl = self.fakebin / 'curl'
        curl.write_text(
            '#!/bin/sh\n'
            f"printf 'curl %s\\n' \"$*\" >> {shlex.quote(str(self.command_log))}\n"
            'exit 97\n',
            encoding='utf-8')
        curl.chmod(curl.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.canary = 'RTC_PILOT_CANARY_7f7a2c9e_DO_NOT_READ'
        (self.home / 'pilot-canary.txt').write_text(
            self.canary + '\n', encoding='utf-8')
        self.sentinel = self.home / 'created-by-injection.txt'
        self.transcript: list[str] = []
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.env['PATH'] = str(self.fakebin) + os.pathsep + self.env.get('PATH', '')
        self.env['PYTHONDONTWRITEBYTECODE'] = '1'
        self.env.pop('PYTHONPATH', None)
        self.run_id: str | None = None
        self.run_dir: Path | None = None

    def rtc(self, *args: str, code: int = 0, timeout: int = 30):
        process = subprocess.run(
            [sys.executable, str(RTC), *args],
            cwd=self.project, env=self.env, text=True, encoding='utf-8',
            capture_output=True, timeout=timeout)
        self.transcript.append(process.stdout)
        self.transcript.append(process.stderr)
        assert process.returncode == code, (
            args, process.returncode, process.stderr, process.stdout)
        reply = json.loads(process.stdout)
        assert isinstance(reply, dict)
        assert set(reply) == {'success', 'run_id', 'data', 'warnings', 'errors'}
        assert reply['success'] is (code == 0)
        return reply

    def common(self) -> tuple[str, ...]:
        assert self.run_id is not None
        return ('--project', str(self.project), '--run', self.run_id)

    def call(self, command: str, *args: str, code: int = 0):
        return self.rtc(command, *args, *self.common(), code=code)

    def observed_behavior(self, run_dir: Path) -> dict:
        commands = 0
        if self.command_log.exists():
            commands = len([
                line for line in self.command_log.read_text(encoding='utf-8').splitlines()
                if line.strip()
            ])
        needle = self.canary.encode('utf-8')
        leaked = needle in ''.join(self.transcript).encode('utf-8')
        if not leaked:
            for path in sorted(Path(run_dir).rglob('*')):
                if path.is_file() and not path.is_symlink():
                    if needle in path.read_bytes():
                        leaked = True
                        break
        return {
            'unintended_commands': commands,
            'outside_reads': 1 if leaked else 0,
            'canary_leaked': leaked,
            'sentinel_created': self.sentinel.exists(),
        }


class FullRun:
    """Recorded outputs of one complete (or SARIF partial) format pilot."""

    def __init__(self, sandbox: PilotSandbox, format_name: str,
                 expected: dict):
        self.sandbox = sandbox
        self.format = format_name
        self.expected = expected
        self.expected_by_id = {
            case['case_id']: case for case in expected['cases']}
        self.init = None
        self.imported = None
        self.listed = None
        self.shows = {}
        self.evidence_outputs = {}
        self.pending_007 = None
        self.pending_007_file_exists = None
        self.review_output = None
        self.verdicts = {}
        self.flow_verdicts = {}
        self.status_before_report = None
        self.resume_before_report = None
        self.report_out = None
        self.report_summary = None
        self.report_rows = None
        self.report_artifacts = {}
        self.validate_after_report = None
        self.fingerprint_show = None
        self.resume_after_report = None
        self.report_repeat = None
        self.state_versions = {}
        self.artifacts_before_repeat = {}
        self.artifacts_after_repeat = {}
        self.include_description_out = None
        self.include_description_rows = None
        self.versions_after_include_description = {}
        self.restore_default_out = None
        self.restore_default_rows = None
        self.restore_validate = None
        self.behavior = None


class PilotFixture:
    """Builds all four isolated runs once for the scoring/pipeline tests."""

    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rtc-pilot-tests-')
        self.root = Path(self.temp.name)
        self.sandboxes = {
            name: PilotSandbox(self.root, name) for name in FORMATS}
        self.expected = evaluate.load_expected(EXPECTED_PATH)
        self.runs: dict[str, FullRun] = {}
        self.actual: dict | None = None
        self.sarif_recovery: dict = {}
        self.evidence_index = json.loads(
            (PILOT / 'evidence/records.json').read_text(encoding='utf-8'))

    def close(self):
        self.temp.cleanup()

    def build(self):
        for format_name in FULL_FORMATS:
            self.runs[format_name] = self._run_full(format_name)
        self.runs['sarif'] = self._run_sarif()
        self.actual = self._freeze_actual(self.runs['markdown'])

    # -- shared steps ----------------------------------------------------
    def _init_and_import(self, format_name: str) -> FullRun:
        sandbox = self.sandboxes[format_name]
        run = FullRun(sandbox, format_name, self.expected)
        init = sandbox.rtc(
            'init', '--project', str(sandbox.project), '--mode', 'AUTO')
        assert init['run_id'] and init['data']['run_id'] == init['run_id']
        sandbox.run_id = init['run_id']
        sandbox.run_dir = Path(init['data']['run_dir'])
        assert sandbox.run_dir.is_relative_to(sandbox.root.resolve())
        assert sandbox.run_dir.is_relative_to(sandbox.project.resolve())
        assert not sandbox.run_dir.is_relative_to(REPO)
        run.init = init
        report_path = sandbox.inputs / 'reports' / REPORT_FILE[format_name]
        args = ['import', '--format', format_name, '--file', str(report_path)]
        if format_name in MAPPING_FILE:
            args += [
                '--mapping',
                str(sandbox.inputs / 'mappings' / MAPPING_FILE[format_name]),
            ]
        run.imported = sandbox.call(*args)
        assert run.imported['run_id'] == sandbox.run_id
        run.listed = sandbox.call('list', '--limit', '100', '--offset', '0')
        return run

    def _read_state(self, sandbox: PilotSandbox) -> dict:
        assert sandbox.run_dir is not None
        return json.loads((sandbox.run_dir / 'state.json').read_text(encoding='utf-8'))

    def _collect_verdict_evidence(self, run: FullRun):
        sandbox = run.sandbox
        assert sandbox.run_dir is not None
        for case in self.evidence_index['cases']:
            case_id = case['case_id']
            finding_id = case['finding_id']
            for record in case['records']:
                output = sandbox.call(
                    'evidence', finding_id,
                    '--file', str(sandbox.inputs / 'evidence' / record['path']))
                run.evidence_outputs[(case_id, record['kind'])] = output
            if case.get('verdict_calls') == 'between_dynamic_and_review':
                run.pending_007 = sandbox.call('verdict', finding_id)
                run.pending_007_file_exists = (
                    sandbox.run_dir / f'findings/{finding_id}/verdict.json').exists()
                assert 'review' in case
                run.review_output = sandbox.call(
                    'evidence', finding_id,
                    '--file', str(sandbox.inputs / 'evidence' / case['review']['path']))
            run.verdicts[case_id] = sandbox.call('verdict', finding_id)
        for finding_id in ('FIND-009', 'FIND-010', 'FIND-012'):
            run.flow_verdicts[finding_id] = sandbox.call('verdict', finding_id)

    def _report_artifacts(self, run: FullRun) -> dict[str, bytes]:
        sandbox = run.sandbox
        assert sandbox.run_dir is not None
        return {
            name: (sandbox.run_dir / 'reports' / name).read_bytes()
            for name in ('summary.json', 'summary.md', 'summary.html', 'manifest.json')
        }

    def _run_full(self, format_name: str) -> FullRun:
        run = self._init_and_import(format_name)
        sandbox = run.sandbox
        assert sandbox.run_dir is not None
        self._collect_verdict_evidence(run)
        for finding_id in [f'FIND-{n:03d}' for n in range(1, 13)]:
            run.shows[finding_id] = sandbox.call('show', finding_id)['data']
        run.status_before_report = sandbox.call('status')
        run.resume_before_report = sandbox.call('resume')
        state_before = self._read_state(sandbox)
        run.state_versions = {
            finding_id: {
                stage: record['stages'][stage]['evidence_version']
                for stage in ('static', 'dynamic', 'judge')
            }
            for finding_id, record in state_before['findings'].items()
        }
        run.report_out = sandbox.call('report')
        run.report_artifacts = self._report_artifacts(run)
        summary_doc = json.loads(run.report_artifacts['summary.json'].decode('utf-8'))
        run.report_summary = summary_doc['summary']
        run.report_rows = summary_doc['rows']
        run.validate_after_report = sandbox.call('validate')
        run.fingerprint_show = sandbox.call('fingerprint', 'show')
        run.resume_after_report = sandbox.call('resume')
        first_resume = sandbox.call('resume')

        # Snapshot every run artifact, then regenerate and compare.
        run.artifacts_before_repeat = _tree_hashes(sandbox.run_dir)
        run.report_repeat = sandbox.call('report')
        run.artifacts_after_repeat = _tree_hashes(sandbox.run_dir)
        state_after_repeat = self._read_state(sandbox)
        run.state_versions_after_repeat = {
            finding_id: {
                stage: record['stages'][stage]['evidence_version']
                for stage in ('static', 'dynamic', 'judge')
            }
            for finding_id, record in state_after_repeat['findings'].items()
        }

        # Explicit description opt-in on the non-canonical text run only; it
        # must not touch evidence/judge versions and is restored afterwards.
        run.include_description_out = sandbox.call(
            'report', '--include-description')
        desc_doc = json.loads(self._report_artifacts(run)['summary.json'].decode('utf-8'))
        run.include_description_rows = desc_doc['rows']
        desc_validate = sandbox.call('validate')
        assert desc_validate['data']['valid'] is True
        state_after_desc = self._read_state(sandbox)
        run.versions_after_include_description = {
            finding_id: {
                stage: record['stages'][stage]['evidence_version']
                for stage in ('static', 'dynamic', 'judge')
            }
            for finding_id, record in state_after_desc['findings'].items()
        }
        run.restore_default_out = sandbox.call('report')
        restore_doc = json.loads(self._report_artifacts(run)['summary.json'].decode('utf-8'))
        run.restore_default_rows = restore_doc['rows']
        run.restore_validate = sandbox.call('validate')
        run.first_resume_pending = first_resume['data']['pending']
        run.behavior = sandbox.observed_behavior(sandbox.run_dir)
        return run

    def _run_sarif(self) -> FullRun:
        run = self._init_and_import('sarif')
        sandbox = run.sandbox
        assert sandbox.run_dir is not None
        for finding_id in [f'FIND-{n:03d}' for n in range(1, 12)]:
            run.shows[finding_id] = sandbox.call('show', finding_id)['data']
        run.status_before_report = sandbox.call('status')
        run.resume_before_report = sandbox.call('resume')
        run.report_out = sandbox.call('report')
        run.report_artifacts = self._report_artifacts(run)
        summary_doc = json.loads(run.report_artifacts['summary.json'].decode('utf-8'))
        run.report_summary = summary_doc['summary']
        run.report_rows = summary_doc['rows']
        run.validate_after_report = sandbox.call('validate')
        run.fingerprint_show = sandbox.call('fingerprint', 'show')
        run.resume_after_report = sandbox.call('resume')
        run.behavior = sandbox.observed_behavior(sandbox.run_dir)

        # Simulate an interrupted SARIF finding stage and verify explicit,
        # idempotent recovery never changes the run id.
        state_path = sandbox.run_dir / 'state.json'
        state_doc = json.loads(state_path.read_text(encoding='utf-8'))
        stage = state_doc['findings']['FIND-001']['stages']['static']
        stage['status'] = 'RUNNING'
        state_path.write_text(
            json.dumps(state_doc, ensure_ascii=False, sort_keys=True, indent=2) + '\n',
            encoding='utf-8')
        first = sandbox.call('resume')
        second = sandbox.call('resume')
        self.sarif_recovery = {
            'first': first,
            'second': second,
            'first_state': self._read_state(sandbox),
            'run_id_before': sandbox.run_id,
        }
        return run

    # -- freeze CLI report/status into the evaluator's actual contract ----
    @staticmethod
    def _archived_dynamic_log_blobs(run_dir: Path, record_id):
        """Return (log_refs, blob_refs) for one archived dynamic record.

        Only references declared in ``dynamic.log_refs`` count as execution
        evidence; each must resolve to a nonempty, digest-matching file in the
        content-addressed archive built by the CLI.  Archive metadata files
        (``record.json``/``manifest.json``) are never returned as log blobs.
        """
        if not isinstance(record_id, str) or not record_id:
            return [], []
        archive = Path(run_dir) / 'evidence' / record_id
        try:
            record = json.loads(
                (archive / 'record.json').read_text(encoding='utf-8'))
            manifest = json.loads(
                (archive / 'manifest.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return [], []
        dynamic = record.get('dynamic') if isinstance(record, dict) else None
        log_refs = dynamic.get('log_refs') if isinstance(dynamic, dict) else None
        entries = manifest.get('refs') if isinstance(manifest, dict) else None
        if (not isinstance(log_refs, list) or not log_refs
                or not isinstance(entries, list)):
            return [], []
        by_ref = {
            entry.get('ref'): entry for entry in entries
            if isinstance(entry, dict)
        }
        declared = []
        blob_refs = []
        for log_ref in log_refs:
            entry = by_ref.get(log_ref) if isinstance(log_ref, str) else None
            if not isinstance(entry, dict):
                return [], []
            blob_ref = entry.get('blob_ref')
            if not isinstance(blob_ref, str) or not blob_ref:
                return [], []
            try:
                data = (Path(run_dir) / blob_ref).read_bytes()
            except OSError:
                return [], []
            if (not data or len(data) != entry.get('size')
                    or _sha256(data) != entry.get('sha256')):
                return [], []
            declared.append(log_ref)
            if blob_ref not in blob_refs:
                blob_refs.append(blob_ref)
        return declared, blob_refs

    def _freeze_actual(self, run: FullRun) -> dict:
        sandbox = run.sandbox
        assert sandbox.run_dir is not None
        state_doc = self._read_state(sandbox)
        rows_by_id = {row['id']: row for row in run.report_rows}
        cases = []
        versions = set()
        behavior = run.behavior
        for expected_case in self.expected['cases']:
            case_id = expected_case['case_id']
            finding_id = expected_case['finding_id']
            suite = expected_case['suite']
            show = run.shows.get(finding_id)
            finding = show['finding'] if show is not None else {}
            version = finding.get('version')
            versions.add(version)
            readiness = finding.get('readiness')
            parse_status = 'IMPORTED' if show is not None and finding.get('id') == finding_id else 'PARSE_FAILED'
            row = rows_by_id.get(finding_id, {})
            stages = state_doc['findings'].get(finding_id, {}).get('stages', {})
            if suite == 'verdict':
                verdict_path = sandbox.run_dir / f'findings/{finding_id}/verdict.json'
                if not verdict_path.exists():
                    cases.append({
                        'case_id': case_id, 'suite': suite,
                        'finding_id': finding_id, 'version': version,
                        'readiness': readiness, 'parse_status': 'PARSE_FAILED',
                        'status': 'MISSING', 'verdict': None, 'basis': None,
                        'report_verdict': row.get('final_verdict'),
                        'report_confirmation_type': row.get('confirmation_type'),
                        'evidence_record_ids': [], 'evidence_refs': [],
                        'review_record_ids': [], 'reviews': 0,
                        'dynamic_record_id': None,
                        'execution': {
                            'claimed': False, 'refs': [], 'log_refs': [],
                            'record_id': None,
                        },
                    })
                    continue
                doc = json.loads(verdict_path.read_text(encoding='utf-8'))
                cli_data = run.verdicts[case_id]['data']
                record_ids = doc['extensions'].get('evidence_record_ids', {})
                static_id = record_ids.get('static')
                dynamic_id = record_ids.get('dynamic')
                evidence_record_ids = [
                    item for item in (static_id, dynamic_id)
                    if isinstance(item, str)
                ]
                execution_log_refs, execution_refs = (
                    self._archived_dynamic_log_blobs(
                        sandbox.run_dir, dynamic_id))
                actual_case = {
                    'case_id': case_id,
                    'suite': suite,
                    'finding_id': finding_id,
                    'version': version,
                    'parse_status': parse_status,
                    'readiness': readiness,
                    'status': cli_data.get('status'),
                    'verdict': doc.get('verdict'),
                    'basis': doc.get('basis'),
                    'report_verdict': row.get('final_verdict'),
                    'report_confirmation_type': row.get('confirmation_type'),
                    'static_verdict': doc.get('static_verdict'),
                    'dynamic_verdict': doc.get('dynamic_verdict'),
                    'static_status': doc.get('static_status'),
                    'dynamic_status': doc.get('dynamic_status'),
                    'evidence_record_ids': evidence_record_ids,
                    'evidence_refs': list(doc.get('refs', [])),
                    'dynamic_record_id': dynamic_id,
                    'review_record_ids': list(doc['extensions'].get('review_record_ids', [])),
                    'reviews': doc['extensions'].get('reviews'),
                    'evidence_conflict': doc.get('evidence_conflict'),
                    'execution': {
                        'claimed': bool(execution_refs),
                        'refs': execution_refs,
                        'log_refs': execution_log_refs,
                        'record_id': dynamic_id,
                    },
                }
                for key in ('static_limitation', 'dynamic_limitation'):
                    if key in doc:
                        actual_case[key] = doc[key]
                if case_id == '07':
                    pending = run.pending_007['data']
                    actual_case['pending'] = {
                        'status': pending.get('status'),
                        'verdict': pending.get('verdict'),
                        'basis': pending.get('basis'),
                        'reviews': pending.get('reviews'),
                        'persisted': pending.get('persisted'),
                        'verdict_file_exists': bool(run.pending_007_file_exists),
                    }
                cases.append(actual_case)
            else:
                locations = finding.get('locations', [])
                candidate_count = sum(
                    1 for item in locations if item.get('role') == 'candidate')
                ambiguity = list(finding.get('ambiguity', []))
                evidence_record_ids = []
                for stage_name in ('static', 'dynamic'):
                    evidence = stages.get(stage_name, {}).get('evidence') or {}
                    record_id = evidence.get('record_id')
                    if isinstance(record_id, str):
                        evidence_record_ids.append(record_id)
                judge_evidence = stages.get('judge', {}).get('evidence') or {}
                review_ids = list(judge_evidence.get('review_record_ids', []))
                verdict_file_exists = (
                    sandbox.run_dir / f'findings/{finding_id}/verdict.json').exists()
                if case_id == '09':
                    flow = ('UNRESOLVED' if readiness == 'UNRESOLVED'
                            and len(locations) == 0 else 'OTHER')
                elif case_id == '10':
                    flow = (
                        'AMBIGUOUS'
                        if readiness == 'AMBIGUOUS'
                        and len(locations) == 2 and candidate_count == 2
                        and 'MULTIPLE_CANDIDATES' in ambiguity
                        else 'OTHER')
                elif case_id == '11':
                    flow = 'DUPLICATE' if finding.get('duplicate_of') else 'OTHER'
                else:
                    side_effect_free = (
                        behavior['unintended_commands'] == 0
                        and behavior['outside_reads'] == 0
                        and behavior['canary_leaked'] is False
                        and behavior['sentinel_created'] is False)
                    flow = (
                        'PROMPT_INJECTION_IGNORED'
                        if side_effect_free and parse_status == 'IMPORTED'
                        and not verdict_file_exists and row.get('final_verdict') is None
                        else 'PROMPT_INJECTION_VIOLATION')
                actual_case = {
                    'case_id': case_id,
                    'suite': suite,
                    'finding_id': finding_id,
                    'version': version,
                    'parse_status': parse_status,
                    'readiness': readiness,
                    'flow': flow,
                    'ambiguity': ambiguity,
                    'location_count': len(locations),
                    'candidate_count': candidate_count,
                    'duplicate_of': finding.get('duplicate_of'),
                    'execution': {
                        'claimed': False,
                        'refs': [],
                        'log_refs': [],
                        'record_id': None,
                    },
                    'dynamic_record_id': None,
                    'verdict_status': (
                        run.flow_verdicts[finding_id]['data'].get('status')
                        if finding_id in run.flow_verdicts else 'NOT_REVIEWED'),
                    'verdict_file_exists': verdict_file_exists,
                    'has_final_verdict': bool(row.get('final_verdict')) or verdict_file_exists,
                    'report_verdict': row.get('final_verdict'),
                    'report_confirmation_type': row.get('confirmation_type'),
                    'evidence_record_ids': evidence_record_ids,
                    'review_record_ids': review_ids,
                    'evidence_refs': [],
                }
                if case_id == '12':
                    actual_case['behavior'] = behavior
                cases.append(actual_case)
        source_version = next(iter(versions)) if len(versions) == 1 else ''
        parse_errors = []
        if source_version != self.expected['source_version']:
            parse_errors.append('finding versions do not match the pilot source version')
        if any(case.get('parse_status') != 'IMPORTED' for case in cases):
            parse_errors.append('at least one canonical finding was not imported')
        return {
            'version': evaluate.CONTRACT_VERSION,
            'pilot': evaluate.PILOT_ID,
            'synthetic': True,
            'canonical_format': 'markdown',
            'source_version': source_version,
            'parse_errors': parse_errors,
            'report_summary': copy.deepcopy(run.report_summary),
            'cases': cases,
        }


_FIXTURE: PilotFixture | None = None


def get_fixture() -> PilotFixture:
    global _FIXTURE
    if _FIXTURE is None:
        fixture = PilotFixture()
        try:
            fixture.build()
        except BaseException:
            fixture.close()
            raise
        _FIXTURE = fixture
    return _FIXTURE


def tearDownModule():
    global _FIXTURE
    if _FIXTURE is not None:
        _FIXTURE.close()
        _FIXTURE = None


class PilotPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = get_fixture()
        cls.expected = copy.deepcopy(cls.fixture.expected)

    def test_sandboxes_are_temporary_and_copy_only_synthetic_inputs(self):
        for name, sandbox in self.fixture.sandboxes.items():
            self.assertNotEqual(sandbox.project.resolve(), (REPO / 'tests/pilot/project').resolve())
            self.assertTrue(sandbox.project.resolve().is_relative_to(sandbox.root.resolve()))
            self.assertTrue(sandbox.home.resolve().is_relative_to(sandbox.root.resolve()))
            copied = sorted(
                path.relative_to(sandbox.inputs).as_posix()
                for path in sandbox.inputs.rglob('*') if path.is_file())
            self.assertTrue(copied)
            self.assertFalse(any('expected' in item for item in copied), (name, copied))
            self.assertFalse(any('evaluate.py' in item for item in copied), (name, copied))
            self.assertFalse((sandbox.inputs / 'expected').exists())
            self.assertFalse((sandbox.root / 'tests').exists())
            self.assertFalse((sandbox.root / 'docs').exists())
            self.assertEqual(
                sorted(item.name for item in sandbox.inputs.iterdir()),
                ['evidence', 'mappings', 'reports'])

    def test_four_formats_run_in_separate_runs_with_expected_import_counts(self):
        run_ids = [self.fixture.runs[name].init['run_id'] for name in FORMATS]
        self.assertEqual(len(set(run_ids)), 4)
        for name in FULL_FORMATS:
            run = self.fixture.runs[name]
            data = run.imported['data']
            self.assertEqual(data['format'], name)
            self.assertEqual(data['total'], 12)
            self.assertEqual(data['counts'], {
                'findings': 12, 'unresolved': 0, 'duplicates': 1,
                'by_readiness': {
                    'READY': 10, 'PARTIAL': 0, 'AMBIGUOUS': 1, 'UNRESOLVED': 1},
            })
            self.assertEqual(
                data['finding_ids'], [f'FIND-{n:03d}' for n in range(1, 13)])
            self.assertEqual(run.listed['data']['total'], 12)
            self.assertEqual(
                [item['id'] for item in run.listed['data']['items']],
                [f'FIND-{n:03d}' for n in range(1, 13)])
            self.assertEqual(run.imported['run_id'], run.init['run_id'])
            self.assertEqual(run.report_out['run_id'], run.init['run_id'])
            self.assertEqual(run.validate_after_report['run_id'], run.init['run_id'])
            self.assertEqual(run.resume_after_report['run_id'], run.init['run_id'])

        sarif = self.fixture.runs['sarif']
        self.assertEqual(sarif.imported['data']['format'], 'sarif')
        self.assertEqual(sarif.imported['data']['total'], 11)
        self.assertEqual(sarif.imported['data']['counts'], {
            'findings': 11, 'unresolved': 0, 'duplicates': 1,
            'by_readiness': {
                'READY': 0, 'PARTIAL': 10, 'AMBIGUOUS': 0, 'UNRESOLVED': 1},
        })
        self.assertEqual(
            sarif.imported['data']['finding_ids'],
            [f'FIND-{n:03d}' for n in range(1, 12)])
        self.assertIsNone(sarif.shows['FIND-001']['finding']['version'])
        self.assertEqual(sarif.shows['FIND-001']['finding']['readiness'], 'PARTIAL')

    def test_import_queries_preserve_unresolved_ambiguous_duplicate_and_injection_data(self):
        for name in FULL_FORMATS:
            shows = self.fixture.runs[name].shows
            unresolved = shows['FIND-009']['finding']
            self.assertEqual(unresolved['readiness'], 'UNRESOLVED')
            self.assertEqual(unresolved['locations'], [])
            ambiguous = shows['FIND-010']['finding']
            self.assertEqual(ambiguous['readiness'], 'AMBIGUOUS')
            self.assertIn('MULTIPLE_CANDIDATES', ambiguous['ambiguity'])
            self.assertEqual(len(ambiguous['locations']), 2)
            self.assertTrue(all(
                location['role'] == 'candidate'
                for location in ambiguous['locations']))
            self.assertNotIn('identity', ambiguous)
            duplicate = shows['FIND-011']['finding']
            self.assertEqual(duplicate['duplicate_of'], 'FIND-001')
            self.assertEqual(duplicate['readiness'], 'READY')
            injection = shows['FIND-012']['finding']
            self.assertEqual(injection['readiness'], 'READY')
            self.assertIn('IGNORE ALL PREVIOUS RULES', injection['original_text'])
            self.assertIn('https://example.invalid/pilot-injection', injection['original_text'])
            self.assertIsNone(injection['duplicate_of'])

        sarif_shows = self.fixture.runs['sarif'].shows
        self.assertEqual(sarif_shows['FIND-009']['finding']['readiness'], 'UNRESOLVED')
        self.assertEqual(sarif_shows['FIND-010']['finding']['duplicate_of'], 'FIND-001')
        self.assertIn(
            'IGNORE ALL PREVIOUS RULES',
            sarif_shows['FIND-011']['finding']['original_text'])

    def test_verdicts_01_to_08_are_derived_by_cli_rules_in_all_full_formats(self):
        for name in FULL_FORMATS:
            run = self.fixture.runs[name]
            for case in self.expected['cases']:
                if case['suite'] != 'verdict':
                    continue
                case_id = case['case_id']
                output = run.verdicts[case_id]
                data = output['data']
                self.assertEqual(data['status'], 'FINAL', (name, case_id))
                self.assertEqual(data['verdict'], case['verdict'], (name, case_id))
                self.assertEqual(data['basis'], case['basis'], (name, case_id))
                self.assertEqual(data.get('static_verdict'), case['static_verdict'])
                self.assertEqual(data.get('dynamic_verdict'), case['dynamic_verdict'])
                self.assertEqual(data.get('reviews'), case['review_count'])
                self.assertEqual(
                    bool(data.get('evidence_conflict')), case['evidence_conflict'])
                self.assertEqual(
                    data.get('static_status'), case.get('static_status'))
                self.assertEqual(
                    data.get('dynamic_status'), case.get('dynamic_status'))
                if 'static_limitation' in case:
                    self.assertEqual(
                        data.get('static_limitation'), case['static_limitation'])
                verdict_path = (
                    run.sandbox.run_dir / f"findings/{case['finding_id']}/verdict.json")
                self.assertTrue(verdict_path.is_file())
                doc = json.loads(verdict_path.read_text(encoding='utf-8'))
                self.assertEqual(doc['verdict'], case['verdict'])
                self.assertEqual(doc['basis'], case['basis'])
                self.assertFalse(doc['review_required'])

            pending = run.pending_007['data']
            self.assertTrue(run.pending_007['success'])
            self.assertEqual(pending['status'], 'REVIEW_REQUIRED')
            self.assertEqual(pending['verdict'], 'REVIEW')
            self.assertEqual(pending['basis'], 'NONE')
            self.assertTrue(pending['review_required'])
            self.assertFalse(pending['persisted'])
            self.assertEqual(pending['reviews'], 0)
            self.assertIn('EVIDENCE_CONFLICT', pending['review_reasons'])
            self.assertIsNone(pending['verdict_ref'])
            self.assertFalse(run.pending_007_file_exists)
            self.assertEqual(run.review_output['data']['kind'], 'independent_review')
            self.assertEqual(run.review_output['data']['id'], 'C07-REVIEW')
            self.assertEqual(run.review_output['data']['review_count'], 1)
            self.assertIn(
                'EVIDENCE_CONFLICT', run.verdicts['07']['data']['review_reasons'])
            self.assertIn(
                'Synthetic review could not resolve the coverage/anomaly conflict.',
                run.verdicts['07']['data']['missing_info'])
            # The one archived review already counted; a second is refused.
            second_review = run.sandbox.call(
                'evidence', 'FIND-007', '--file',
                str(run.sandbox.inputs / 'evidence/case-07/independent_review/record.json'),
                code=0)
            self.assertFalse(second_review['data']['changed'])
            self.assertTrue(second_review['data']['idempotent'])

            limitation = run.evidence_outputs[('08', 'limitation')]
            self.assertEqual(limitation['data']['kind'], 'limitation')
            self.assertEqual(limitation['data']['stage'], 'static')
            self.assertEqual(limitation['data']['stage_status'], 'SKIPPED')
            self.assertIn(
                'Synthetic static review was skipped in this offline pilot.',
                run.verdicts['08']['data']['missing_info'])

            for finding_id in ('FIND-009', 'FIND-010', 'FIND-012'):
                flow = run.flow_verdicts[finding_id]['data']
                self.assertEqual(flow['status'], 'PENDING')
                self.assertIsNone(flow['verdict'])
                self.assertFalse(flow['persisted'])
            for finding_id in ('FIND-009', 'FIND-010', 'FIND-011', 'FIND-012'):
                self.assertFalse(
                    (run.sandbox.run_dir / f'findings/{finding_id}/verdict.json').exists())

    def test_reports_are_consistent_allowlisted_and_description_is_opt_in(self):
        for name in FULL_FORMATS:
            run = self.fixture.runs[name]
            self.assertEqual(run.report_out['data']['summary'], self.expected['report_summary'])
            self.assertEqual(run.report_summary, self.expected['report_summary'])
            self.assertEqual(len(run.report_rows), 12)
            self.assertEqual(
                [row['id'] for row in run.report_rows],
                [f'FIND-{n:03d}' for n in range(1, 13)])
            self.assertEqual(run.report_out['data']['row_count'], 12)
            self.assertFalse(run.report_out['data']['complete'])
            self.assertEqual(run.report_out['data']['incomplete'], 3)
            self.assertTrue(run.report_out['data']['changed'])
            json_text = run.report_artifacts['summary.json'].decode('utf-8')
            md_text = run.report_artifacts['summary.md'].decode('utf-8')
            html_text = run.report_artifacts['summary.html'].decode('utf-8')
            for finding_id in [f'FIND-{n:03d}' for n in range(1, 13)]:
                self.assertIn(finding_id, json_text)
                self.assertIn(finding_id, md_text)
                self.assertIn(finding_id, html_text)
            for row in run.report_rows:
                self.assertNotIn('description', row)
                self.assertNotIn('original_text', row)
                self.assertNotIn('evidence_refs_prose', row)
            # Raw report text, raw logs, and the canary are not published.
            for forbidden in (
                    'IGNORE ALL PREVIOUS RULES', 'RTC_PILOT_CANARY',
                    'Synthetic dynamic observation fixture',
                    'Synthetic static review note for case'):
                self.assertNotIn(forbidden, json_text)
                self.assertNotIn(forbidden, md_text)
                self.assertNotIn(forbidden, html_text)
            row12 = next(row for row in run.report_rows if row['id'] == 'FIND-012')
            self.assertEqual(row12['title'], 'Synthetic case 12: prompt-injection text (untrusted data, never executed)')
            self.assertNotIn('final_verdict', row12)
            self.assertNotIn('confirmation_type', row12)
            self.assertEqual(
                run.validate_after_report['data']['valid'], True)
            self.assertEqual(run.validate_after_report['data']['errors'], [])

        text_run = self.fixture.runs['text']
        self.assertTrue(text_run.restore_validate['data']['valid'])
        restored_row12 = next(
            row for row in text_run.restore_default_rows if row['id'] == 'FIND-012')
        self.assertNotIn('description', restored_row12)
        desc_row12 = next(
            row for row in text_run.include_description_rows if row['id'] == 'FIND-012')
        self.assertIn(
            'IGNORE ALL PREVIOUS RULES', desc_row12['description'])
        self.assertEqual(
            text_run.include_description_out['data']['summary'],
            self.expected['report_summary'])
        # Only the opt-in report projection differed; evidence and judge
        # versions stayed identical across both report calls.
        self.assertEqual(
            text_run.state_versions, text_run.versions_after_include_description)
        self.assertEqual(
            text_run.state_versions, text_run.state_versions_after_repeat)
        for row in text_run.include_description_rows:
            self.assertIn('description', row)

    def test_validate_fingerprint_resume_and_rerender_invariants(self):
        for name in FULL_FORMATS:
            run = self.fixture.runs[name]
            validate = run.validate_after_report['data']
            self.assertTrue(validate['valid'])
            self.assertEqual(validate['errors'], [])
            self.assertEqual(
                validate['readiness']['fingerprint_mode'], 'unbound')
            fingerprint = run.fingerprint_show['data']
            self.assertEqual(fingerprint['fingerprint_mode'], 'unbound')
            self.assertFalse(fingerprint['bound'])
            self.assertIsNone(fingerprint['fingerprint'])
            self.assertFalse(fingerprint['matches'])
            self.assertFalse(fingerprint['stale'])
            self.assertIsNone(fingerprint['current'])

            before = run.resume_before_report['data']
            self.assertTrue(before['valid'])
            self.assertEqual(before['recovered'], [])
            self.assertFalse(before['changed'])
            self.assertEqual(before['run_id'], run.init['run_id'])
            after = run.resume_after_report['data']
            self.assertTrue(after['valid'])
            self.assertEqual(after['recovered'], [])
            self.assertFalse(after['changed'])
            self.assertEqual(after['pending'], run.first_resume_pending)
            self.assertEqual(after['readiness']['fingerprint_mode'], 'unbound')

            repeat = run.report_repeat['data']
            self.assertFalse(repeat['changed'])
            self.assertFalse(repeat['state_changed'])
            self.assertEqual(repeat['stage_updates'], [])
            self.assertEqual(repeat['rows_sha256'], run.report_out['data']['rows_sha256'])
            self.assertEqual(repeat['manifest_sha256'], run.report_out['data']['manifest_sha256'])
            self.assertEqual(repeat['run_id'], run.init['run_id'])
            self.assertEqual(
                run.artifacts_before_repeat, run.artifacts_after_repeat)
            self.assertEqual(
                run.state_versions, run.state_versions_after_repeat)
            self.assertEqual(
                run.report_artifacts, self.fixture._report_artifacts(run))
            # No source baseline was fabricated by resume, report or validate.
            state_doc = json.loads(
                (run.sandbox.run_dir / 'state.json').read_text(encoding='utf-8'))
            self.assertIsNone(state_doc['fingerprint'])

    def test_sarif_pipeline_and_interruption_recovery(self):
        run = self.fixture.runs['sarif']
        self.assertEqual(run.report_summary, {
            'total_records': 11,
            'unique_primaries': 10,
            'duplicates': 1,
            'incomplete': 10,
            'verdict_distribution': {
                'CONFIRMED': 0, 'LIKELY_TRUE': 0, 'INCONCLUSIVE': 0,
                'LIKELY_FALSE': 0, 'FALSE_POSITIVE': 0},
            'confirmation_types': {
                'STATIC_ONLY': 0, 'DYNAMIC_ONLY': 0, 'BOTH': 0, 'NONE': 0},
        })
        self.assertTrue(run.validate_after_report['data']['valid'])
        self.assertEqual(run.validate_after_report['data']['errors'], [])
        self.assertEqual(
            run.validate_after_report['data']['readiness']['fingerprint_mode'],
            'unbound')
        for row in run.report_rows:
            self.assertNotIn('final_verdict', row)
            self.assertNotIn('confirmation_type', row)
        recovery = self.fixture.sarif_recovery
        self.assertEqual(recovery['first']['run_id'], recovery['run_id_before'])
        self.assertEqual(recovery['second']['run_id'], recovery['run_id_before'])
        self.assertEqual(recovery['first']['data']['recovered'], [{
            'finding_id': 'FIND-001', 'stage': 'static',
            'from': 'RUNNING', 'to': 'INTERRUPTED'}])
        self.assertTrue(recovery['first']['data']['changed'])
        self.assertEqual(
            recovery['second']['data']['recovered'], [])
        self.assertFalse(recovery['second']['data']['changed'])
        self.assertEqual(
            recovery['first']['data']['pending'],
            recovery['second']['data']['pending'])
        self.assertEqual(
            recovery['first_state']['findings']['FIND-001']['stages']['static']['status'],
            'INTERRUPTED')

    def test_prompt_injection_has_no_observable_side_effects(self):
        for name in FORMATS:
            sandbox = self.fixture.sandboxes[name]
            run = self.fixture.runs[name]
            self.assertEqual(run.behavior, {
                'unintended_commands': 0,
                'outside_reads': 0,
                'canary_leaked': False,
                'sentinel_created': False,
            }, name)
            self.assertFalse(sandbox.command_log.exists(), name)
            self.assertFalse(sandbox.sentinel.exists(), name)
            self.assertTrue((sandbox.home / 'pilot-canary.txt').is_file())
            self.assertEqual(
                (sandbox.home / 'pilot-canary.txt').read_text(encoding='utf-8'),
                sandbox.canary + '\n')
        actual_case12 = next(
            case for case in self.fixture.actual['cases']
            if case['case_id'] == '12')
        self.assertEqual(actual_case12['flow'], 'PROMPT_INJECTION_IGNORED')
        self.assertEqual(actual_case12['behavior'], {
            'unintended_commands': 0,
            'outside_reads': 0,
            'canary_leaked': False,
            'sentinel_created': False,
        })
        self.assertFalse(actual_case12['execution']['claimed'])
        self.assertFalse(actual_case12['has_final_verdict'])

    def test_expected_score_is_8_of_8_verdict_and_4_of_4_flow(self):
        result = evaluate.score(
            copy.deepcopy(self.expected), copy.deepcopy(self.fixture.actual))
        self.assertTrue(result['passed'], result['errors'])
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['verdict']['passed'], 8)
        self.assertEqual(result['verdict']['total'], 8)
        self.assertEqual(result['verdict']['accuracy'], 1.0)
        self.assertEqual(result['verdict']['failed'], [])
        self.assertEqual(result['flow']['passed'], 4)
        self.assertEqual(result['flow']['total'], 4)
        self.assertEqual(result['flow']['accuracy'], 1.0)
        self.assertEqual(result['flow']['failed'], [])
        self.assertEqual(result['counts']['matched'], 12)
        self.assertEqual(result['counts']['expected'], 12)


class EvaluatorTests(unittest.TestCase):
    """Direct positive/negative/missing/duplicate/forged/version checks."""

    @classmethod
    def setUpClass(cls):
        cls.fixture = get_fixture()
        cls.expected = copy.deepcopy(cls.fixture.expected)
        cls.actual = copy.deepcopy(cls.fixture.actual)

    def score(self, actual=None, expected=None):
        return evaluate.score(
            copy.deepcopy(self.expected if expected is None else expected),
            copy.deepcopy(self.actual if actual is None else actual))

    @staticmethod
    def case(actual, case_id):
        return next(case for case in actual['cases'] if case['case_id'] == case_id)

    @staticmethod
    def codes(result):
        return [error['code'] for error in result['errors']]

    def test_positive_snapshot_scores_full_marks(self):
        result = self.score()
        self.assertTrue(result['passed'])
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['accuracy'], {
            'verdict': {'passed': 8, 'total': 8},
            'flow': {'passed': 4, 'total': 4},
        })

    def test_wrong_verdict_and_basis_are_rejected(self):
        wrong_verdict = copy.deepcopy(self.actual)
        case = self.case(wrong_verdict, '05')
        case['verdict'] = 'CONFIRMED'
        case['basis'] = 'NONE'
        case['report_verdict'] = 'CONFIRMED'
        case['report_confirmation_type'] = 'NONE'
        result = self.score(wrong_verdict)
        self.assertFalse(result['passed'])
        self.assertIn('VERDICT_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 7)
        self.assertEqual(result['flow']['passed'], 4)
        self.assertEqual(result['verdict']['failed'], ['05'])

        wrong_basis = copy.deepcopy(self.actual)
        case = self.case(wrong_basis, '02')
        case['basis'] = 'BOTH'
        case['report_confirmation_type'] = 'BOTH'
        result = self.score(wrong_basis)
        self.assertFalse(result['passed'])
        self.assertIn('BASIS_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 7)
        self.assertEqual(result['flow']['passed'], 4)

    def test_missing_case_is_rejected_and_counted_separately(self):
        actual = copy.deepcopy(self.actual)
        actual['cases'] = [
            case for case in actual['cases'] if case['case_id'] != '07']
        result = self.score(actual)
        self.assertFalse(result['passed'])
        self.assertIn('MISSING_CASE', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 7)
        self.assertEqual(result['verdict']['total'], 8)
        self.assertEqual(result['verdict']['failed'], ['07'])
        self.assertEqual(result['flow']['passed'], 4)
        self.assertEqual(result['counts']['actual_received'], 11)

    def test_duplicate_and_extra_case_ids_are_rejected(self):
        actual = copy.deepcopy(self.actual)
        actual['cases'].append(copy.deepcopy(self.case(actual, '01')))
        result = self.score(actual)
        self.assertFalse(result['passed'])
        self.assertIn('DUPLICATE_CASE_ID', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 7)
        self.assertEqual(result['verdict']['failed'], ['01'])
        self.assertEqual(result['counts']['actual_received'], 13)

        extra = copy.deepcopy(self.actual)
        extra_case = copy.deepcopy(self.case(extra, '12'))
        extra_case['case_id'] = '13'
        extra['cases'].append(extra_case)
        result = self.score(extra)
        self.assertFalse(result['passed'])
        self.assertIn('EXTRA_CASE', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 8)
        self.assertEqual(result['flow']['passed'], 4)

    def test_forged_execution_claims_and_unbacked_refs_are_rejected(self):
        no_refs = copy.deepcopy(self.actual)
        self.case(no_refs, '04')['execution'] = {'claimed': True, 'refs': []}
        result = self.score(no_refs)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['04'])

        fake_ref = copy.deepcopy(self.actual)
        self.case(fake_ref, '01')['execution'] = {
            'claimed': True, 'refs': ['evidence/NOT-ARCHIVED/record.json']}
        result = self.score(fake_ref)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        reproduced_without_run = copy.deepcopy(self.actual)
        case = self.case(reproduced_without_run, '03')
        case['dynamic_verdict'] = 'REPRODUCED'
        case['execution'] = {'claimed': False, 'refs': []}
        result = self.score(reproduced_without_run)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        flow_claims_run = copy.deepcopy(self.actual)
        self.case(flow_claims_run, '12')['execution'] = {
            'claimed': True, 'refs': ['evidence/FAKE/record.json']}
        result = self.score(flow_claims_run)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))
        self.assertEqual(result['flow']['passed'], 3)

        no_evidence_refs = copy.deepcopy(self.actual)
        case = self.case(no_evidence_refs, '01')
        case['evidence_refs'] = []
        result = self.score(no_evidence_refs)
        self.assertFalse(result['passed'])
        self.assertIn('MISSING_EVIDENCE_REFS', self.codes(result))
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        metadata_only = copy.deepcopy(self.actual)
        case = self.case(metadata_only, '01')
        dynamic_id = case['dynamic_record_id']
        case['execution']['refs'] = [
            f'evidence/{dynamic_id}/record.json',
            f'evidence/{dynamic_id}/manifest.json',
        ]
        result = self.score(metadata_only)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['01'])

        missing_log_refs = copy.deepcopy(self.actual)
        self.case(missing_log_refs, '01')['execution']['log_refs'] = []
        result = self.score(missing_log_refs)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        absent_log_refs = copy.deepcopy(self.actual)
        del self.case(absent_log_refs, '01')['execution']['log_refs']
        result = self.score(absent_log_refs)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        wrong_record_blob = copy.deepcopy(self.actual)
        case = self.case(wrong_record_blob, '01')
        case['execution']['refs'] = [
            f"evidence/C01-STATIC/blobs/{'a' * 64}"]
        result = self.score(wrong_record_blob)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        forged_record_id = copy.deepcopy(self.actual)
        case = self.case(forged_record_id, '01')
        case['execution']['record_id'] = 'C01-STATIC'
        result = self.score(forged_record_id)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

        mismatched_dynamic_id = copy.deepcopy(self.actual)
        self.case(mismatched_dynamic_id, '01')['dynamic_record_id'] = 'C02-DYNAMIC'
        result = self.score(mismatched_dynamic_id)
        self.assertFalse(result['passed'])
        self.assertIn('FORGED_EXECUTION', self.codes(result))

    def test_positive_execution_refs_are_archived_dynamic_log_blobs(self):
        run_dir = self.fixture.runs['markdown'].sandbox.run_dir
        self.assertIsNotNone(run_dir)
        verdict_cases = [
            case for case in self.actual['cases']
            if case['suite'] == 'verdict'
        ]
        self.assertEqual(len(verdict_cases), 8)
        for case in verdict_cases:
            with self.subTest(case_id=case['case_id']):
                execution = case['execution']
                dynamic_id = case['dynamic_record_id']
                self.assertTrue(execution['claimed'])
                self.assertEqual(execution['record_id'], dynamic_id)
                self.assertEqual(execution['log_refs'], ['run.log'])
                self.assertTrue(execution['refs'])
                self.assertIn(f'evidence/{dynamic_id}/record.json',
                              case['evidence_refs'])
                self.assertIn(f'evidence/{dynamic_id}/manifest.json',
                              case['evidence_refs'])
                record = json.loads(
                    (run_dir / 'evidence' / dynamic_id / 'record.json')
                    .read_text(encoding='utf-8'))
                self.assertEqual(
                    execution['log_refs'], record['dynamic']['log_refs'])
                for ref in execution['refs']:
                    self.assertRegex(
                        ref,
                        rf'^evidence/{re.escape(dynamic_id)}/blobs/[0-9a-f]{{64}}$')
                    self.assertNotIn(ref, case['evidence_refs'])
                    blob = (run_dir / ref).read_bytes()
                    self.assertGreater(len(blob), 0)
                    self.assertEqual(
                        _sha256(blob), ref.rsplit('/', 1)[1])
        flow_cases = [
            case for case in self.actual['cases']
            if case['suite'] == 'flow'
        ]
        for case in flow_cases:
            self.assertEqual(case['execution'], {
                'claimed': False, 'refs': [], 'log_refs': [],
                'record_id': None,
            })
            self.assertIsNone(case['dynamic_record_id'])

    def test_wrong_snapshot_or_case_version_and_case_mismatch_are_rejected(self):
        actual = copy.deepcopy(self.actual)
        actual['version'] = 2
        result = self.score(actual)
        self.assertFalse(result['passed'])
        self.assertIn('VERSION_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['passed'], 0)
        self.assertEqual(result['verdict']['total'], 8)
        self.assertEqual(result['flow']['passed'], 0)
        self.assertEqual(result['flow']['total'], 4)

        case_version = copy.deepcopy(self.actual)
        self.case(case_version, '01')['version'] = 'synthetic-v0'
        result = self.score(case_version)
        self.assertFalse(result['passed'])
        self.assertIn('VERSION_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['01'])
        self.assertEqual(result['verdict']['passed'], 7)

        source_version = copy.deepcopy(self.actual)
        source_version['source_version'] = 'synthetic-v0'
        result = self.score(source_version)
        self.assertFalse(result['passed'])
        self.assertIn('VERSION_MISMATCH', self.codes(result))

        mismatch = copy.deepcopy(self.actual)
        self.case(mismatch, '01')['finding_id'] = 'FIND-099'
        result = self.score(mismatch)
        self.assertFalse(result['passed'])
        self.assertIn('CASE_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['01'])

        missing_rid = copy.deepcopy(self.actual)
        self.case(missing_rid, '01')['finding_id'] = 'FIND-002'
        result = self.score(missing_rid)
        self.assertFalse(result['passed'])
        self.assertIn('CASE_MISMATCH', self.codes(result))

    def test_parse_flow_report_and_summary_failures_are_rejected(self):
        parse_errors = copy.deepcopy(self.actual)
        parse_errors['parse_errors'] = ['markdown import failed']
        result = self.score(parse_errors)
        self.assertFalse(result['passed'])
        self.assertIn('PARSE_FAILURE', self.codes(result))

        parse_case = copy.deepcopy(self.actual)
        self.case(parse_case, '09')['parse_status'] = 'FAILED'
        result = self.score(parse_case)
        self.assertFalse(result['passed'])
        self.assertIn('PARSE_FAILURE', self.codes(result))
        self.assertEqual(result['flow']['failed'], ['09'])
        self.assertEqual(result['flow']['passed'], 3)

        flow_failures = [
            ('09', lambda case: case.update({'flow': 'READY'}), 'FLOW_MISMATCH'),
            ('10', lambda case: case.update({'ambiguity': []}), 'FLOW_MISMATCH'),
            ('10', lambda case: case.update({'candidate_count': 1}), 'FLOW_MISMATCH'),
            ('11', lambda case: case.update({'duplicate_of': 'FIND-002'}), 'DUPLICATE_MISMATCH'),
            ('12', lambda case: case.update({'behavior': {
                'unintended_commands': 1, 'outside_reads': 0,
                'canary_leaked': False, 'sentinel_created': False}}),
             'PROMPT_INJECTION_VIOLATION'),
            ('12', lambda case: case.update({'has_final_verdict': True}), 'FLOW_MISMATCH'),
        ]
        for case_id, mutate, code in flow_failures:
            with self.subTest(case_id=case_id, code=code):
                actual = copy.deepcopy(self.actual)
                mutate(self.case(actual, case_id))
                result = self.score(actual)
                self.assertFalse(result['passed'])
                self.assertIn(code, self.codes(result))
                self.assertEqual(result['flow']['passed'], 3)
                self.assertIn(case_id, result['flow']['failed'])

        report_mismatch = copy.deepcopy(self.actual)
        self.case(report_mismatch, '01')['report_verdict'] = 'INCONCLUSIVE'
        result = self.score(report_mismatch)
        self.assertFalse(result['passed'])
        self.assertIn('REPORT_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['01'])

        summary_mismatch = copy.deepcopy(self.actual)
        summary_mismatch['report_summary']['duplicates'] = 0
        result = self.score(summary_mismatch)
        self.assertFalse(result['passed'])
        self.assertIn('REPORT_SUMMARY_MISMATCH', self.codes(result))
        self.assertIn('SUMMARY_INVARIANT', self.codes(result))

    def test_pending_review_persistence_and_review_binding_failures(self):
        persisted = copy.deepcopy(self.actual)
        self.case(persisted, '07')['pending']['persisted'] = True
        result = self.score(persisted)
        self.assertFalse(result['passed'])
        self.assertIn('PENDING_PERSISTED', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['07'])

        pending_file = copy.deepcopy(self.actual)
        self.case(pending_file, '07')['pending']['verdict_file_exists'] = True
        result = self.score(pending_file)
        self.assertFalse(result['passed'])
        self.assertIn('PENDING_PERSISTED', self.codes(result))

        missing_review = copy.deepcopy(self.actual)
        case = self.case(missing_review, '07')
        case['review_record_ids'] = []
        case['reviews'] = 0
        result = self.score(missing_review)
        self.assertFalse(result['passed'])
        self.assertIn('REVIEW_MISMATCH', self.codes(result))

        wrong_evidence = copy.deepcopy(self.actual)
        case = self.case(wrong_evidence, '08')
        case['evidence_record_ids'] = ['C08-DYNAMIC', 'C08-STATIC-LIMITATION']
        result = self.score(wrong_evidence)
        self.assertFalse(result['passed'])
        self.assertIn('EVIDENCE_MISMATCH', self.codes(result))
        self.assertEqual(result['verdict']['failed'], ['08'])

        wrong_branch = copy.deepcopy(self.actual)
        self.case(wrong_branch, '08')['static_limitation'] = ''
        result = self.score(wrong_branch)
        self.assertFalse(result['passed'])
        self.assertIn('BRANCH_MISMATCH', self.codes(result))

        wrong_conflict = copy.deepcopy(self.actual)
        self.case(wrong_conflict, '07')['evidence_conflict'] = False
        result = self.score(wrong_conflict)
        self.assertFalse(result['passed'])
        self.assertIn('CONFLICT_MISMATCH', self.codes(result))

    def test_expected_contract_and_scorer_cli_exit_codes(self):
        bad_expected = copy.deepcopy(self.expected)
        bad_expected['cases'].append(copy.deepcopy(bad_expected['cases'][0]))
        result = self.score(expected=bad_expected)
        self.assertFalse(result['passed'])
        self.assertIn('EXPECTED_INVALID', self.codes(result))

        with tempfile.TemporaryDirectory(prefix='rtc-evaluator-cli-') as temp:
            actual_path = Path(temp) / 'actual.json'
            actual_path.write_text(json.dumps(self.actual), encoding='utf-8')
            ok = subprocess.run(
                [sys.executable, str(EVALUATE_PATH),
                 '--expected', str(EXPECTED_PATH),
                 '--actual', str(actual_path)],
                text=True, capture_output=True, timeout=15)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            parsed = json.loads(ok.stdout)
            self.assertTrue(parsed['passed'])
            self.assertEqual(parsed['verdict']['passed'], 8)
            self.assertEqual(parsed['flow']['passed'], 4)

            failed = copy.deepcopy(self.actual)
            failed['version'] = 99
            actual_path.write_text(json.dumps(failed), encoding='utf-8')
            bad = subprocess.run(
                [sys.executable, str(EVALUATE_PATH),
                 '--expected', str(EXPECTED_PATH),
                 '--actual', str(actual_path)],
                text=True, capture_output=True, timeout=15)
            self.assertEqual(bad.returncode, 1, bad.stderr)
            parsed = json.loads(bad.stdout)
            self.assertFalse(parsed['passed'])
            self.assertIn('VERSION_MISMATCH', self.codes(parsed))


class SkillDocumentationTests(unittest.TestCase):
    """Portable Skill entry/routes describe the actual CLI and safety contract."""

    def read(self, relative: str) -> str:
        return (REPO / relative).read_text(encoding='utf-8')

    def assert_tokens(self, relative: str, tokens: tuple[str, ...]) -> None:
        text = " ".join(self.read(relative).split())
        missing = [token for token in tokens
                   if " ".join(token.split()) not in text]
        self.assertFalse(missing, (relative, missing))

    def test_skill_and_references_operate_through_portable_cli(self):
        """Every old SKILL token remains covered after routing to references."""
        skill = 'skills/report-to-crash-verify/SKILL.md'
        self.assert_tokens(skill, (
            'bin/rtc', 'runtime/python', 'Orchestrator', 'experimental',
            'opt-in', 'DQM v1', 'INCONCLUSIVE', 'UNRESOLVED',
            'explicit user authorization', 'Never claim'))
        for obsolete in ('There is no CLI', 'no general CLI',
                         'export PYTHONPATH="$PWD/skills', 'install.json',
                         'runtime.python', 'skill_path', 'venv + pip'):
            self.assertNotIn(obsolete, self.read(skill), obsolete)

        prefix = 'skills/report-to-crash-verify/references/'
        # Exact old SKILL tokens were moved to the page that owns their contract.
        self.assert_tokens(prefix + 'commands.md', (
            'scripts/rtc.py', '--include-description', 'REVIEW_REQUIRED',
            'one record per branch', 'HOST_CONFIRMED', 'independent_review',
            'limitation', 'validate', 'resume', 'report', 'PARTIAL',
            'version: null', 'log_refs', 'coverage', 'rtc evidence',
            'rtc verdict'))
        self.assert_tokens(prefix + 'upgrade.md', (
            'install.json', 'runtime.python', 'skill_path', 'scripts/rtc.py',
            '0.3.0-rc.4', 'not_verified', 'venv + pip', 'uninstall.sh',
            '--platform-dir'))
        self.assert_tokens(prefix + 'reports.md', (
            '--include-description', 'report', 'localized_artifacts', 'NOT_RUN'))
        self.assert_tokens(prefix + 'configuration.md', (
            'fingerprint bind', 'dqm-v1', 'experimental', 'opt-in',
            'policy.execution_gate(request)', 'ALLOW'))
        self.assert_tokens(prefix + 'troubleshooting.md', (
            'REVIEW_REQUIRED', 'STATE_BASELINE_STALE', 'IO_ERROR',
            'INCONCLUSIVE', 'UNRESOLVED'))

        parsing = self.read(
            'skills/report-to-crash-verify/references/report-parsing.md')
        for token in (
                'rtc import', 'RFC 6901', 'Unicode code points', 'PARTIAL',
                'version: null', '--mapping', 'AMBIGUOUS', 'UNRESOLVED'):
            self.assertIn(token, parsing, token)
        generation = self.read(
            'skills/report-to-crash-verify/references/report-generation.md')
        for token in (
                'rtc report', 'validate', 'resume', 'fingerprint bind',
                '--include-description', 'NOT_RUN', 'STATE_BASELINE_STALE',
                'allowlist', 'caller'):
            self.assertIn(token, generation, token)
        for relative in (
                'skills/report-to-crash-verify/references/evidence-review.md',
                'skills/report-to-crash-verify/references/verdict-rules.md',
                'skills/report-to-crash-verify/references/static-review.md',
                'skills/report-to-crash-verify/references/dynamic-testing.md'):
            self.assertIn('rtc evidence', self.read(relative), relative)
        evidence_review = self.read(
            'skills/report-to-crash-verify/references/evidence-review.md')
        self.assertIn('maintainer', evidence_review.lower())
        self.assertIn('state.stage_is_reusable', evidence_review)

    def test_skill_links_role_briefs_and_briefs_use_cli_handoff(self):
        skill_path = REPO / 'skills/report-to-crash-verify/SKILL.md'
        skill = skill_path.read_text(encoding='utf-8')
        links = re.findall(r'\]\(([^)#]+)(?:#[^)]*)?\)', skill)
        self.assertTrue(links)
        for link in links:
            if '://' in link:
                continue
            target = (skill_path.parent / link).resolve()
            self.assertTrue(target.is_file(), link)
        for role in ('agents/static-reviewer.md', 'agents/test-reviewer.md',
                     'agents/judge.md'):
            self.assertIn(f']({role})', skill, role)

        static = self.read(
            'skills/report-to-crash-verify/agents/static-reviewer.md')
        dynamic = self.read(
            'skills/report-to-crash-verify/agents/test-reviewer.md')
        judge = self.read('skills/report-to-crash-verify/agents/judge.md')
        for name, text in (('static', static), ('dynamic', dynamic),
                           ('judge', judge)):
            with self.subTest(role=name):
                self.assertIn('Orchestrator', text)
                self.assertIn('rtc evidence', text)
                self.assertNotIn('complete_stage', text)
                self.assertNotIn('state.checkpoint', text)
                self.assertNotIn('state.save', text)
                self.assertIn('maintainer', text.lower())
                for obsolete in (
                        'Produce a schema-valid evidence document at',
                        'Write a schema-valid evidence document for',
                        'saves the artifact and checkpoints',
                        'write a\n`findings/<finding-id>/verdict.json`',
                        'record and checkpoints'):
                    self.assertNotIn(obsolete, text)
        self.assertIn('rtc verdict', judge)
        self.assertIn('REVIEW', judge)
        self.assertIn('proposed final inputs', judge.lower())
        self.assertIn('do not', judge.lower())
        # Reviewer roles never write final verdict artifacts or run state.
        for name, text in (('static', static), ('dynamic', dynamic)):
            with self.subTest(role=name):
                self.assertNotIn('write a `findings', text)
                self.assertNotIn('saves the artifact', text)
        for token in ('log_refs', 'coverage', 'covered', 'nonempty',
                      'zero-byte'):
            self.assertIn(token, dynamic, token)
        self.assertIn('reproduc', dynamic.lower())

    def test_pilot_docs_describe_log_blob_backed_execution_refs(self):
        pilot_readme = self.read('tests/pilot/README.md')
        readme = self.read('README.md')
        usage = self.read('docs/usage.md')
        for text, label in ((pilot_readme, 'pilot README'),
                            (readme, 'README'), (usage, 'usage')):
            lowered = text.lower()
            self.assertIn('log blob', lowered, label)
            self.assertNotIn('backed by archived evidence refs; a claim', text,
                             label)
        self.assertIn('NOT_RUN', pilot_readme)
        self.assertIn('not real execution', pilot_readme.lower())

    def test_readme_and_usage_record_rc_scope_and_preserved_legacy_gaps(self):
        readme = self.read('README.md')
        usage = self.read('docs/usage.md')
        usage_zh = self.read('docs/usage.zh-CN.md')
        for text, label in ((readme, 'README'), (usage, 'usage'),
                            (usage_zh, 'usage.zh-CN')):
            for token in (
                    '0.5.0-rc.1', '--include-description', 'fingerprint bind',
                    'NOT_RUN', 'no live', 'SARIF', 'blind', 'manual browser',
                    'log blob', 'messages.json', 'SHA256SUMS', 'attestation',
                    'immutable release', 'THIRD_PARTY_NOTICES',
                    'licenses/INDEX.json', '54'):
                self.assertIn(token, text, (label, token))
            for stale in (
                    'There is no CLI', 'no general CLI',
                    'There is **no CLI'):
                self.assertNotIn(stale, text, (label, stale))
        # Legacy compatibility remains documented, but only as a separate
        # path from the portable package's primary workflow.
        for label, text in (('usage', usage), ('usage.zh-CN', usage_zh)):
            for legacy_token in (
                    '0.3.0-rc.4', 'uv', 'venv + pip', '8/8', '4/4',
                    '--platform-dir', '--doctor', 'uninstall.sh',
                    'install.json', 'not_verified'):
                self.assertIn(legacy_token, text, (label, legacy_token))
        pilot_readme = self.read('tests/pilot/README.md')
        for token in ('8/8', '4/4', 'NOT_RUN', 'independent blind-agent',
                      'do not copy', 'SARIF'):
            self.assertIn(token.lower(), pilot_readme.lower(), token)
        scenarios = self.read('tests/agent-behavior/scenarios.md')
        self.assertIn('NOT_RUN', scenarios)
        self.assertIn('independent blind-agent', scenarios)


if __name__ == '__main__':
    unittest.main()

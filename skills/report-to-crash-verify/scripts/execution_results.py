"""Bind approved controller job results, diagnostics and coverage to evidence.

This module turns a verified terminal project-job snapshot and a bounded
artifact directory into a dynamic evidence record proposal (or a limitation
proposal).  It never executes a process or invents coverage/execution facts.
Fake or simulated results are never accepted as real dynamic evidence: they
can only yield a limitation record.  Provenance is recorded under
``extensions.rtc_execution`` and checked when archiving and validating.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path

import observations
import execution_plan as _plan

try:  # controller-side callers import the full repo; installed CLI may not.
    from tools.controller import collect as _collect
except ImportError:  # evidence validation needs only the allow-list names
    _collect = None


def _artifact_collector():
    if _collect is None:
        raise ResultEvidenceError('ARTIFACT_COLLECTOR_UNAVAILABLE',
                                  'the controller artifact collector is unavailable')
    return _collect

BINDING_VERSION = 1
BINDING_KEY = 'rtc_execution'
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')


class ResultEvidenceError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


def canonical_bytes(value) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False,
                          allow_nan=False, separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError) as exc:
        raise ResultEvidenceError('BINDING_INVALID', 'binding is not canonical JSON') from exc


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def binding_digest(binding: Mapping) -> str:
    if not isinstance(binding, Mapping):
        raise ResultEvidenceError('BINDING_INVALID', 'binding must be a mapping')
    core = dict(binding)
    core.pop('binding_sha256', None)
    return _sha(canonical_bytes(core))


def load_plan_for_job(run_dir, job: Mapping) -> dict:
    plan_id = job.get('plan_id')
    if not isinstance(plan_id, str) or not _HEX64.fullmatch(plan_id):
        raise ResultEvidenceError('PLAN_INVALID', 'job has no valid plan id')
    path = Path(run_dir) / 'execution' / 'plans' / (plan_id + '.json')
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ResultEvidenceError('PLAN_UNAVAILABLE', 'job plan is unavailable') from exc
    if len(raw) > 1024 * 1024:
        raise ResultEvidenceError('PLAN_INVALID', 'job plan is too large')
    try:
        plan = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError) as exc:
        raise ResultEvidenceError('PLAN_INVALID', 'job plan is invalid JSON') from exc
    try:
        normalized = _plan.validate_plan(plan)
    except Exception as exc:
        raise ResultEvidenceError('PLAN_INVALID', 'job plan fails validation') from exc
    if _plan.plan_id(normalized) != plan_id or job.get('run_id') != normalized.get('run_id'):
        raise ResultEvidenceError('PLAN_MISMATCH', 'job plan does not match the job')
    return normalized


def _job_dict(job):
    if hasattr(job, 'as_dict'):
        job = job.as_dict()
    if not isinstance(job, Mapping):
        raise ResultEvidenceError('JOB_INVALID', 'job snapshot must be a mapping')
    return job


def build_binding(run_dir, job, finding_id: str, version: str,
                  artifact_digests: Mapping, extra: Mapping | None = None) -> dict:
    job = _job_dict(job)
    plan = load_plan_for_job(run_dir, job)
    if job.get('run_id') != Path(run_dir).name:
        raise ResultEvidenceError('RUN_MISMATCH', 'job belongs to another run')
    if finding_id not in (job.get('finding_ids') or ()):
        raise ResultEvidenceError('FINDING_MISMATCH', 'finding is not associated with the job')
    if not isinstance(version, str) or not version:
        raise ResultEvidenceError('VERSION_REQUIRED', 'a source version is required')
    if not isinstance(artifact_digests, Mapping) or not artifact_digests:
        raise ResultEvidenceError('ARTIFACT_BINDING_REQUIRED', 'artifact digests are required')
    allowed_artifacts = _collect.ALLOWED_ARTIFACTS if _collect is not None else ('run.log', 'sanitizer.log', 'coverage.json')
    for name, digest in artifact_digests.items():
        if name not in allowed_artifacts or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise ResultEvidenceError('ARTIFACT_BINDING_INVALID', 'artifact digest binding is invalid')
    binding = {
        'schema_version': BINDING_VERSION,
        'run_id': job.get('run_id'),
        'project_id': job.get('project_id'),
        'plan_id': job.get('plan_id'),
        'job_id': job.get('job_id'),
        'finding_id': finding_id,
        'version': version,
        'recipe_id': job.get('recipe_id'),
        'recipe_version': job.get('recipe_version'),
        'recipe_commands_digest': job.get('recipe_commands_digest'),
        'build_key': job.get('build_key'),
        'test_key': job.get('test_key'),
        'source_sha256': plan.get('source_sha256'),
        'image_digest': plan.get('image_digest'),
        'test_ids': list(plan.get('test_ids') or ()),
        'status': job.get('status'),
        'executed_real': job.get('executed_real'),
        'simulated': job.get('simulated'),
        'synthetic': job.get('synthetic'),
        'artifact_sha256': dict(sorted(artifact_digests.items())),
    }
    if extra:
        if not isinstance(extra, Mapping):
            raise ResultEvidenceError('BINDING_INVALID', 'extra binding must be a mapping')
        for key in extra:
            if key in binding or key == 'binding_sha256':
                raise ResultEvidenceError('BINDING_INVALID', 'binding key is reserved')
        binding.update(extra)
    binding['binding_sha256'] = binding_digest(binding)
    return binding


def _real_execution(job: Mapping) -> bool:
    return (job.get('executed_real') is True and job.get('simulated') is False
            and job.get('synthetic') is False)


def _safe_prediction(job_test: Mapping, artifacts: Mapping,
                     related, finding: Mapping, test_ids) -> tuple:
    """Derive the observation from bound artifacts and the job result.

    A sanitizer marker that cannot prove a clean run blocks a negative
    verdict.  Coverage must have a real file and target a path from the
    normalized finding.  Returns ``(observation, coverage, sanitizer)``.
    """
    status = job_test.get('status')
    exit_code = job_test.get('exit_code')
    if type(exit_code) is not int:
        exit_code = None
    if status != 'COMPLETED':
        collection = 'FAILED' if status == 'EXECUTION_FAILED' else 'INTERRUPTED'
        target = {'EXECUTION_FAILED': 'EXECUTION_FAILED', 'BUILD_FAILED': 'BUILD_FAILED'}.get(status, 'FAILED')
        obs = observations.record_observation(collection, exit_code, target, None, None)
        return obs, None, None
    if 'run.log' not in artifacts:
        raise ResultEvidenceError('NO_RUN_LOG', 'run log is required for a dynamic claim')
    if 'coverage.json' not in artifacts:
        obs = observations.record_observation('COMPLETED', exit_code, 'COMPLETED', None, None)
        return obs, None, None
    try:
        coverage = _artifact_collector().parse_coverage_document(
            artifacts['coverage.json'], finding_id=finding.get('id'),
            test_ids=test_ids, finding=finding)
        covered = observations.coverage_flag(coverage['level'])
    except Exception:
        obs = observations.record_observation('COMPLETED', exit_code, 'COMPLETED', None, None)
        return obs, None, None
    if 'sanitizer.log' not in artifacts:
        obs = observations.record_observation('COMPLETED', exit_code, 'COMPLETED', None, related)
        return obs, coverage, None
    sanitizer = _artifact_collector().parse_sanitizer_log(
        artifacts['sanitizer.log'].decode('utf-8', 'replace'))
    states = [item['availability'] for item in sanitizer['detectors'].values()]
    if any(state == 'FULL' for state in states):
        # A full anomaly report is affirmative evidence.  It cannot be
        # labelled unrelated by the caller without a persisted review.
        related = None if related is not True else True
    elif (any(state == 'INCOMPLETE' for state in states)
          or all(state != 'CLEAN' for state in states)):
        related = None
        covered = None
    obs = observations.record_observation('COMPLETED', exit_code, 'COMPLETED', covered, related)
    obs['coverage_evidence'] = coverage
    return obs, coverage, sanitizer


def proposed_evidence(run_dir, job, finding: Mapping, *, artifacts_dir,
                      record_id: str, related):
    """Return ``(record, artifact_dir)`` for a job and finding.

    Synthetic, failed or incomplete job results yield a limitation record;
    only a real completed job with collected non-empty artifacts can yield a
    dynamic record.  Artifact files are read here with the bounded collector.
    """
    job_dict = _job_dict(job)
    finding_id = finding.get('id')
    version = finding.get('version')
    if not isinstance(finding_id, str) or not isinstance(version, str) or not version.strip():
        raise ResultEvidenceError('FINDING_INVALID', 'finding needs id and source version')
    if job_dict.get('run_id') != Path(run_dir).name or finding_id not in (job_dict.get('finding_ids') or ()):
        raise ResultEvidenceError('FINDING_MISMATCH', 'finding is not associated with the job')
    if related not in (True, False, None):
        raise ResultEvidenceError('RELATED_INVALID', 'related must be boolean or null')
    try:
        collector = _artifact_collector()
        collected = collector.collect_artifacts(str(artifacts_dir))
    except Exception as exc:
        code = getattr(exc, 'code', 'ARTIFACT_COLLECTION_FAILED')
        return _limitation(record_id, finding_id, version, job_dict, code, artifacts_dir), str(artifacts_dir)
    artifacts = collected['artifacts']
    digests = collected['sha256']
    if 'run.log' not in artifacts:
        return _limitation(record_id, finding_id, version, job_dict, 'NO_RUN_LOG', artifacts_dir), str(artifacts_dir)
    collector = _artifact_collector()
    sanitizer = (collector.parse_sanitizer_log(artifacts['sanitizer.log'].decode('utf-8', 'replace'))
                 if 'sanitizer.log' in artifacts else None)
    if not _real_execution(job_dict):
        return _limitation(record_id, finding_id, version, job_dict,
                           'EXECUTION_NOT_REAL', artifacts_dir), str(artifacts_dir)
    plan = load_plan_for_job(run_dir, job_dict)
    test_phase = job_dict.get('test') or {}
    status = test_phase.get('status')
    exit_code = test_phase.get('exit_code')
    if type(exit_code) is not int:
        exit_code = None
    try:
        observation, coverage, sanitizer = _safe_prediction(
            test_phase, artifacts, related, finding, plan['test_ids'])
    except ResultEvidenceError as exc:
        return _limitation(record_id, finding_id, version, job_dict, exc.code, artifacts_dir), str(artifacts_dir)
    if status != 'COMPLETED':
        # A real failing or timed-out job is a dynamic observation with the
        # failure status, not a "not executed" limitation.
        binding_extra = {'detector_availability': {}, 'coverage_level': None,
                         'coverage_test_id': None,
                         'observation_sha256': hashlib.sha256(canonical_bytes({
                             key: observation.get(key) for key in (
                                 'collection_status', 'process_exit_code', 'target_status',
                                 'covered', 'related', 'dynamic_verdict', 'evidence_conflict')})).hexdigest()}
        binding = build_binding(run_dir, job_dict, finding_id, version, digests, extra=binding_extra)
        dynamic = dict(observation)
        dynamic['log_refs'] = ['run.log'] + (['sanitizer.log'] if 'sanitizer.log' in artifacts else [])
        dynamic['configuration'] = {'recipe_id': binding['recipe_id'], 'image_digest': binding['image_digest'], 'test_ids': binding['test_ids']}
        return {
            'kind': 'dynamic', 'id': record_id, 'finding_id': finding_id, 'version': version,
            'provenance': {'kind': 'DYNAMIC_TEST', 'source': 'controller job ' + str(job_dict.get('job_id'))},
            'refs': dynamic['log_refs'], 'dynamic': dynamic,
            'extensions': {BINDING_KEY: binding},
        }, str(artifacts_dir)
    coverage = observation.pop('coverage_evidence', None)
    if coverage is None:
        # A coverage file that could not be matched to this finding/source
        # is not a basis for any covered/uncovered claim.
        observation = observations.record_observation(
            observation['collection_status'], observation['process_exit_code'],
            observation['target_status'], None, None)
    # Preserve the actual observed relation for review; an anomaly marked
    # unrelated by the caller becomes an explicit conflict via None instead.
    extra = {}
    log_refs = ['run.log'] + (['sanitizer.log'] if 'sanitizer.log' in artifacts else [])
    dynamic = dict(observation)
    dynamic['log_refs'] = log_refs
    if coverage is not None:
        dynamic['coverage'] = {'level': coverage['level'], 'refs': ['coverage.json'],
                               'details': {'test_id': coverage['test_id'], 'targets': coverage['targets'],
                                           'covered_targets': coverage['covered']}}
    if sanitizer is not None:
        dynamic['diagnostics'] = sanitizer['detectors']
    binding_extra = {
        'detector_availability': {k: v['availability'] for k, v in sanitizer['detectors'].items()} if sanitizer else {},
        'coverage_level': coverage['level'] if coverage else None,
        'coverage_test_id': coverage['test_id'] if coverage else None,
        'observation_sha256': hashlib.sha256(canonical_bytes({
            key: dynamic.get(key) for key in (
                'collection_status', 'process_exit_code', 'target_status',
                'covered', 'related', 'dynamic_verdict', 'evidence_conflict')})).hexdigest(),
    }
    used_digests = {name: digests[name] for name in set(log_refs)
                    | ({'coverage.json'} if coverage is not None else set())}
    binding = build_binding(run_dir, job_dict, finding_id, version, used_digests, extra=binding_extra)
    if type(test_phase.get('duration_ms')) is int:
        dynamic['duration_ms'] = test_phase['duration_ms']
    dynamic['configuration'] = {'recipe_id': binding['recipe_id'], 'image_digest': binding['image_digest'], 'test_ids': binding['test_ids']}
    record = {
        'kind': 'dynamic', 'id': record_id, 'finding_id': finding_id, 'version': version,
        'provenance': {'kind': 'DYNAMIC_TEST', 'source': 'controller job ' + str(job_dict.get('job_id'))},
        'refs': sorted(set(log_refs) | ({'coverage.json'} if coverage else set())),
        'dynamic': dynamic,
        'extensions': {BINDING_KEY: binding},
    }
    return record, str(artifacts_dir)


def _limitation(record_id: str, finding_id: str, version: str, job: Mapping, reason: str,
                artifacts_dir=None) -> dict:
    if artifacts_dir is not None:
        path = Path(artifacts_dir) / 'collector-limitation.txt'
        if not os.path.lexists(path):
            path.write_text('A dynamic evidence record was not produced: ' + reason + '\n', encoding='utf-8')
    return {
        'kind': 'limitation', 'id': record_id, 'finding_id': finding_id, 'version': version,
        'provenance': {'kind': 'OTHER', 'source': 'controller job evidence collector'},
        'refs': ['collector-limitation.txt'],
        'limitation': {'branch': 'dynamic', 'status': 'SKIPPED', 'reason': reason,
                       'gaps': ['No real dynamic evidence was archived for this job.']},
    }


def validate_execution_extension(run_dir, record: Mapping, *, artifacts: Mapping | None = None) -> None:
    """Raise ResultEvidenceError when a provenance extension is inconsistent."""
    if not isinstance(record, Mapping) or record.get('kind') != 'dynamic':
        return
    ext = (record.get('extensions') or {})
    if not isinstance(ext, Mapping) or BINDING_KEY not in ext:
        return
    binding = ext[BINDING_KEY]
    if not isinstance(binding, Mapping) or binding.get('schema_version') != BINDING_VERSION:
        raise ResultEvidenceError('BINDING_INVALID', 'execution binding is invalid')
    expected = binding.get('binding_sha256')
    try:
        if not isinstance(expected, str) or not _HEX64.fullmatch(expected) or expected != binding_digest(binding):
            raise ResultEvidenceError('BINDING_TAMPERED', 'execution binding digest does not match')
    except (TypeError, ValueError) as exc:
        raise ResultEvidenceError('BINDING_TAMPERED', 'execution binding digest does not match') from exc
    for key in ('run_id', 'finding_id', 'version', 'plan_id', 'source_sha256', 'image_digest', 'test_ids', 'artifact_sha256'):
        if key not in binding:
            raise ResultEvidenceError('BINDING_INVALID', 'execution binding is incomplete')
    if binding['run_id'] != Path(run_dir).name or binding['finding_id'] != record.get('finding_id') or binding['version'] != record.get('version'):
        raise ResultEvidenceError('BINDING_MISMATCH', 'execution binding does not match the record')
    job_id = binding.get('job_id')
    if not isinstance(job_id, str) or not re.fullmatch(r'job-[0-9a-f]{32}', job_id):
        raise ResultEvidenceError('BINDING_INVALID', 'execution binding job id is invalid')
    job_path = Path(run_dir) / 'execution' / 'jobs' / (job_id + '.json')
    try:
        job_doc = json.loads(job_path.read_bytes().decode('utf-8'))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ResultEvidenceError('BINDING_JOB_UNAVAILABLE', 'execution binding job is unavailable') from exc
    job = job_doc.get('job') if isinstance(job_doc, Mapping) else None
    if not isinstance(job, Mapping) or job.get('job_id') != job_id or job.get('run_id') != binding['run_id']:
        raise ResultEvidenceError('BINDING_JOB_MISMATCH', 'execution binding job is inconsistent')
    for key in ('project_id', 'plan_id', 'recipe_id', 'recipe_version', 'recipe_commands_digest',
                'build_key', 'test_key', 'status', 'executed_real', 'simulated', 'synthetic'):
        if job.get(key) != binding.get(key):
            raise ResultEvidenceError('BINDING_JOB_MISMATCH', 'execution binding does not match the job result')
    if binding['finding_id'] not in (job.get('finding_ids') or ()):
        raise ResultEvidenceError('FINDING_MISMATCH', 'finding is not associated with the job')
    if not _real_execution(job):
        raise ResultEvidenceError('BINDING_NOT_REAL', 'fake or incomplete job cannot back dynamic evidence')
    job_test = job.get('test') if isinstance(job.get('test'), Mapping) else {}
    if job_test.get('cleanup') not in ('CLEAN', 'NOT_APPLICABLE'):
        raise ResultEvidenceError('BINDING_CLEANUP_PENDING', 'job cleanup is not proven')
    if job_test.get('status') != 'COMPLETED':
        raise ResultEvidenceError('BINDING_NOT_COMPLETED', 'job has no completed test result')
    try:
        plan = _plan.validate_plan(json.loads((Path(run_dir) / 'execution' / 'plans' / (binding['plan_id'] + '.json')).read_bytes()))
    except Exception as exc:
        raise ResultEvidenceError('BINDING_PLAN_UNAVAILABLE', 'execution binding plan is unavailable') from exc
    if _plan.plan_id(plan) != binding['plan_id'] or plan['run_id'] != binding['run_id'] or plan['source_sha256'] != binding['source_sha256'] or plan['image_digest'] != binding['image_digest'] or plan['test_ids'] != binding['test_ids']:
        raise ResultEvidenceError('BINDING_MISMATCH', 'execution binding does not match its plan')
    if job.get('project_id') != plan.get('project_id') or job.get('recipe_id') != plan.get('recipe_id'):
        raise ResultEvidenceError('BINDING_JOB_MISMATCH', 'job identity does not match its plan')
    artifact_map = binding.get('artifact_sha256')
    if not isinstance(artifact_map, Mapping) or not artifact_map:
        raise ResultEvidenceError('BINDING_INVALID', 'execution artifact binding is invalid')
    allowed_artifacts = _collect.ALLOWED_ARTIFACTS if _collect is not None else ('run.log', 'sanitizer.log', 'coverage.json')
    for name, digest in artifact_map.items():
        if name not in allowed_artifacts or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise ResultEvidenceError('BINDING_INVALID', 'execution artifact binding is invalid')
    if artifacts is not None:
        actual = {str(name).rsplit('/', 1)[-1]: _sha(data) for name, data in artifacts.items()}
        for name, digest in artifact_map.items():
            if actual.get(name) != digest:
                raise ResultEvidenceError('BINDING_ARTIFACT_MISMATCH', 'execution artifact digest does not match')


def validate_record_binding(record: Mapping, finding_id: str, version: str) -> None:
    """Validate record-local execution binding fields before archiving."""
    if not isinstance(record, Mapping):
        raise ResultEvidenceError('BINDING_INVALID', 'record is invalid')
    binding = ((record.get('extensions') or {}).get(BINDING_KEY)
               if isinstance(record.get('extensions'), Mapping) else None)
    if not isinstance(binding, Mapping) or binding.get('schema_version') != BINDING_VERSION:
        raise ResultEvidenceError('BINDING_INVALID', 'execution binding is invalid')
    expected = binding.get('binding_sha256')
    if not isinstance(expected, str) or not _HEX64.fullmatch(expected) or expected != binding_digest(binding):
        raise ResultEvidenceError('BINDING_TAMPERED', 'execution binding digest does not match')
    if (binding.get('finding_id') != finding_id or binding.get('version') != version
            or record.get('finding_id') != finding_id or record.get('version') != version):
        raise ResultEvidenceError('BINDING_MISMATCH', 'execution binding does not match the record')
    for key in ('run_id', 'plan_id', 'source_sha256', 'image_digest', 'test_ids', 'artifact_sha256'):
        if key not in binding:
            raise ResultEvidenceError('BINDING_INVALID', 'execution binding is incomplete')
    dynamic = record.get('dynamic') if isinstance(record.get('dynamic'), Mapping) else {}
    observed = hashlib.sha256(canonical_bytes({key: dynamic.get(key) for key in (
        'collection_status', 'process_exit_code', 'target_status',
        'covered', 'related', 'dynamic_verdict', 'evidence_conflict')})).hexdigest()
    if binding.get('observation_sha256') != observed:
        raise ResultEvidenceError('BINDING_TAMPERED', 'dynamic observation does not match its binding')
    expected_coverage = binding.get('coverage_level')
    coverage = dynamic.get('coverage')
    if ((coverage is not None and (not isinstance(coverage, Mapping) or coverage.get('level') != expected_coverage))
            or (coverage is None and expected_coverage is not None)):
        raise ResultEvidenceError('BINDING_TAMPERED', 'dynamic coverage does not match its binding')


__all__ = ['ResultEvidenceError', 'binding_digest', 'build_binding', 'load_plan_for_job',
           'proposed_evidence', 'validate_execution_extension', 'validate_record_binding',
           'BINDING_KEY', 'BINDING_VERSION']

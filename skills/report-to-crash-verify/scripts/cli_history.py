"""Historical dynamic evidence in an isolated run namespace (v0.3 Task 9).

History is never a current execution observation: importing it writes only
``history/`` and ``history.json`` and never changes execution jobs, the
current budget ledger, finding branches, verdicts or test counts.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

import run_store
import state
from rtc import CommandError

HISTORY_VERSION = 1
HISTORY_FILE = 'history.json'
HISTORY_DIR = 'history'
HISTORY_BINDINGS_VERSION = 1
HISTORY_BINDINGS_FILE = 'history-bindings.json'
MAX_HISTORY_BYTES = 1024 * 1024
_BINDING_KIND = 'rtc-history-finding-bindings'
_BINDING_DOCUMENT_KEYS = frozenset({
    'schema_version', 'kind', 'run_id', 'bindings'})
_BINDING_ENTRY_KEYS = frozenset({
    'finding_id', 'finding_version', 'record_id', 'record_digest',
    'summary_sha256', 'source', 'version', 'environment', 'configuration',
    'run_id', 'basis'})
_EVIDENCE_REF_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_FINDING_ID_RE = re.compile(r'FIND-[0-9]{3,}\Z')
_CONTENT_KEYS = frozenset({'schema_version', 'id', 'source', 'version', 'environment',
                           'configuration', 'kind', 'status', 'summary', 'refs'})


def _bad(message):
    raise CommandError('BAD_ARGUMENTS', message)


def _conflict(message):
    raise CommandError('STATE_CONFLICT', message)


def _read_json(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise CommandError('IO_ERROR', 'historical evidence could not be read')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('historical evidence manifest is unsafe')
    if info.st_size > MAX_HISTORY_BYTES:
        _bad('historical evidence is too large')
    try:
        raw = path.read_bytes()
    except OSError:
        raise CommandError('IO_ERROR', 'historical evidence could not be read')
    try:
        return json.loads(raw.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise CommandError('STATE_CONFLICT', 'historical evidence index is invalid') from exc


def validate_record(value):
    if not isinstance(value, Mapping) or set(value) != _CONTENT_KEYS:
        _bad('historical evidence record must contain the documented fields only')
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        _bad('historical evidence schema version is invalid')
    for key in ('id', 'source'):
        if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > 512:
            _bad('historical evidence identifier or source is invalid')
    if value['version'] is None or value['version'] == '':
        _bad('historical evidence must name a source version')
    if not isinstance(value['environment'], (str, Mapping)) or not value['environment']:
        _bad('historical evidence must name its environment')
    if not isinstance(value['configuration'], Mapping):
        _bad('historical evidence configuration is invalid')
    if value['kind'] not in ('CI_TEST', 'SANITIZER', 'COVERAGE', 'ANOMALY'):
        _bad('historical evidence kind is invalid')
    if value['status'] not in ('PASSED', 'FAILED', 'SKIPPED', 'ERROR'):
        _bad('historical evidence status is invalid')
    if value['summary'] is not None and (not isinstance(value['summary'], str) or len(value['summary']) > 4000):
        _bad('historical evidence summary is invalid')
    refs = value['refs']
    if (not isinstance(refs, list) or not refs or len(refs) > 32
            or any(not isinstance(item, str) or not item.strip() for item in refs)
            or len(set(refs)) != len(refs)):
        _bad('historical evidence requires unique nonempty references')
    return copy.deepcopy(dict(value))


def _record_id(value):
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()


def _summary_digest(summary):
    if not isinstance(summary, str) or not summary:
        return None
    return hashlib.sha256(summary.encode('utf-8')).hexdigest()


def _validate_bindings_document(document, run_id):
    if (not isinstance(document, Mapping)
            or set(document) != _BINDING_DOCUMENT_KEYS
            or type(document.get('schema_version')) is not int
            or document.get('schema_version') != HISTORY_BINDINGS_VERSION
            or document.get('kind') != _BINDING_KIND
            or document.get('run_id') != run_id
            or not isinstance(document.get('bindings'), list)):
        _conflict('historical dependency binding document is invalid')
    for entry in document['bindings']:
        if not isinstance(entry, Mapping) or set(entry) != _BINDING_ENTRY_KEYS:
            _conflict('historical dependency binding entry is invalid')
        if (not isinstance(entry.get('finding_id'), str)
                or _FINDING_ID_RE.fullmatch(entry['finding_id']) is None
                or not isinstance(entry.get('finding_version'), str)
                or not entry['finding_version']
                or not isinstance(entry.get('record_id'), str)
                or not entry['record_id'].strip()
                or len(entry['record_id']) > 512
                or not isinstance(entry.get('record_digest'), str)
                or re.fullmatch(r'[0-9a-f]{64}', entry['record_digest']) is None
                or not isinstance(entry.get('summary_sha256'), str)
                or re.fullmatch(r'[0-9a-f]{64}', entry['summary_sha256']) is None
                or not isinstance(entry.get('source'), str)
                or not entry['source'].strip()
                or entry.get('version') is None or entry.get('version') == ''
                or not isinstance(entry.get('environment'), (str, Mapping))
                or not entry['environment']
                or not isinstance(entry.get('configuration'), Mapping)
                or not isinstance(entry.get('run_id'), str)
                or not entry['run_id']
                or not isinstance(entry.get('basis'), list)
                or not entry['basis']
                or len(set(entry['basis'])) != len(entry['basis'])
                or any(not isinstance(item, str)
                       or _EVIDENCE_REF_RE.fullmatch(item) is None
                       for item in entry['basis'])):
            _conflict('historical dependency binding entry is invalid')
        if entry['run_id'] != run_id:
            _conflict('historical dependency binding belongs to another run')
    return copy.deepcopy(dict(document))


def _read_bindings(run_dir):
    """Read strict optional bindings; corruption is an error, never empty."""
    path = Path(run_dir) / HISTORY_BINDINGS_FILE
    if not os.path.lexists(path):
        return None
    document = _read_json(path)
    if document is None:
        _conflict('historical dependency binding document is invalid')
    return _validate_bindings_document(document, Path(run_dir).name)


def _finding_evidence_ids(state_doc, finding_id):
    result = set()
    finding = (state_doc.get('findings', {}) or {}).get(finding_id, {})
    for stage in (finding.get('stages') or {}).values():
        if not isinstance(stage, Mapping):
            continue
        candidates = [stage.get('evidence')]
        if isinstance(stage.get('history'), list):
            candidates.extend(stage['history'])
        for item in candidates:
            if isinstance(item, Mapping):
                record_id = item.get('record_id')
                if isinstance(record_id, str):
                    result.add(record_id)
                nested = item.get('evidence_record_ids')
                if isinstance(nested, Mapping):
                    result.update(value for value in nested.values()
                                  if isinstance(value, str))
                reviews = item.get('review_record_ids')
                if isinstance(reviews, list):
                    result.update(value for value in reviews
                                  if isinstance(value, str))
    return result


def _validated_finding_evidence_ids(run_dir, state_doc, finding_id,
                                    finding_version):
    import cli_review
    result = set()
    for record_id in _finding_evidence_ids(state_doc, finding_id):
        if _EVIDENCE_REF_RE.fullmatch(record_id) is None:
            continue
        try:
            info = cli_review._inspect_archive(run_dir, record_id)
        except Exception:
            continue
        record = info.get('record') if isinstance(info, Mapping) else None
        if (info.get('valid') is True and isinstance(record, Mapping)
                and record.get('finding_id') == finding_id
                and record.get('version') == finding_version):
            result.add(record_id)
    return result


def _dependency_digest(finding_id, finding_version, entries):
    payload = {
        'schema_version': HISTORY_BINDINGS_VERSION,
        'finding_id': finding_id,
        'finding_version': finding_version,
        'dependencies': entries,
    }
    try:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                         allow_nan=False, separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, UnicodeError) as exc:
        raise CommandError('STATE_CONFLICT',
                           'historical dependency binding is invalid') from exc
    return hashlib.sha256(raw).hexdigest()


def _selected_dependencies(run_dir, finding_id, finding_version,
                          *, state_doc=None):
    """Return (ordered comparable dependencies, per-entry evaluations)."""
    bindings = _read_bindings(run_dir)
    if bindings is None:
        return [], []
    matching = [entry for entry in bindings['bindings']
                if entry['finding_id'] == finding_id
                and entry['finding_version'] == finding_version]
    if not matching:
        return [], []
    index = _read_json(Path(run_dir) / HISTORY_FILE)
    run_id = Path(run_dir).name
    if (not isinstance(index, Mapping)
            or index.get('schema_version') != HISTORY_VERSION
            or index.get('run_id') != run_id
            or not isinstance(index.get('records'), Mapping)):
        _conflict('historical dependency history index is invalid')
    if state_doc is None:
        try:
            state_doc = state.load_state(Path(run_dir) / 'state.json')
        except Exception:
            _conflict('historical dependency finding state is invalid')
    evidence_ids = _validated_finding_evidence_ids(
        run_dir, state_doc, finding_id, finding_version)
    selected = []
    evaluations = []
    for entry in matching:
        try:
            record = load_history(run_dir, entry['record_id'])
        except Exception:
            _conflict('historical dependency record is missing or invalid')
        meta = index['records'].get(entry['record_id'])
        actual = _record_id(record)
        if (not isinstance(meta, Mapping)
                or meta.get('digest') != entry['record_digest']
                or actual != entry['record_digest']):
            _conflict('historical dependency content does not match its binding')
        if (entry['run_id'] != index.get('run_id')
                or index.get('run_id') != run_id):
            _conflict('historical dependency run does not match its binding')
        if _summary_digest(record.get('summary')) != entry['summary_sha256']:
            _conflict('historical dependency summary does not match its binding')
        reasons = list(comparable(
            record, source_sha256=entry['source'],
            version=finding_version, environment=entry['environment'],
            configuration=entry['configuration'])['reasons'])
        if record.get('version') != entry.get('version'):
            if 'VERSION_DIFFERENT' not in reasons:
                reasons.append('VERSION_DIFFERENT')
        if any(ref not in evidence_ids for ref in entry['basis']):
            _conflict(
                'historical dependency basis is not present for the finding')
        if reasons:
            evaluations.append({
                'record_id': entry['record_id'], 'comparable': False,
                'reasons': sorted(set(reasons))})
            continue
        evaluations.append({
            'record_id': entry['record_id'], 'comparable': True,
            'reasons': []})
        selected.append(copy.deepcopy(entry))
    return selected, evaluations


def _load_record(path):
    value = _read_json(path)
    if value is None:
        _bad('historical evidence source file was not found')
    return validate_record(value)


def _atomic_write(path, data):
    fd, tmp = tempfile.mkstemp(prefix='.history-', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def import_history(*, file_path, project=None, output=None, run_id=None, cwd=None, environ=None):
    """Import one closed historical record into the run's isolated index."""
    record = _load_record(Path(file_path))
    digest = _record_id(record)
    context = run_store.locate_run(project=project, output=output, run_id=run_id, cwd=cwd, environ=environ)
    if run_id is None:
        _bad('history import requires an explicit run id')
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(project=project, output=output, run_id=run_id, cwd=cwd, environ=environ)
        run_dir = Path(context['run_dir'])
        index_path = run_dir / HISTORY_FILE
        index = _read_json(index_path) or {'schema_version': HISTORY_VERSION, 'run_id': run_id, 'records': {}}
        if (not isinstance(index, dict) or index.get('schema_version') != 1
                or index.get('run_id') != run_id or not isinstance(index.get('records'), dict)):
            _conflict('historical evidence index does not match this run')
        existing = index['records'].get(record['id'])
        if existing is not None:
            if existing.get('digest') == digest:
                return {'run_id': run_id, 'id': record['id'], 'digest': digest,
                        'changed': False, 'idempotent': True}
            _conflict('historical evidence id already has different content')
        history_dir = run_dir / HISTORY_DIR
        if os.path.lexists(history_dir) and (history_dir.is_symlink() or not history_dir.is_dir()):
            _conflict('historical evidence directory is unsafe')
        history_dir.mkdir(exist_ok=True)
        (history_dir / (digest + '.json')).write_bytes(
            json.dumps(record, sort_keys=True, ensure_ascii=False, indent=1).encode('utf-8'))
        index['records'][record['id']] = {'id': record['id'], 'digest': digest, 'kind': record['kind'],
                                           'source': record['source'], 'version': record['version'],
                                           'status': record['status']}
        _atomic_write(index_path, json.dumps(index, sort_keys=True, ensure_ascii=False, indent=1).encode('utf-8'))
        return {'run_id': run_id, 'id': record['id'], 'digest': digest,
                'changed': True, 'idempotent': False}


def bind_history(*, record_id, finding_id, basis, project=None, output=None,
                 run_id=None, cwd=None, environ=None):
    """Bind one history record explicitly to a finding and evidence basis.

    Existing history records are never modified.  The relationship lives in a
    separate versioned ``history-bindings.json`` document.
    """
    if run_id is None:
        _bad('history binding requires an explicit run id')
    if (not isinstance(record_id, str) or not record_id.strip()
            or len(record_id) > 512):
        _bad('history binding record id is invalid')
    if (not isinstance(finding_id, str)
            or _FINDING_ID_RE.fullmatch(finding_id) is None):
        _bad('history binding finding id is invalid')
    if (not isinstance(basis, (list, tuple))
            or not basis or len(basis) > 32
            or len(set(basis)) != len(basis)
            or any(not isinstance(item, str)
                   or _EVIDENCE_REF_RE.fullmatch(item) is None
                   for item in basis)):
        _bad('history binding basis references are invalid')
    context = run_store.locate_run(project=project, output=output,
                                   run_id=run_id, cwd=cwd, environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(project=project, output=output,
                                       run_id=run_id, cwd=cwd, environ=environ)
        run_dir = Path(context['run_dir'])
        if run_dir.name != run_id:
            _conflict('historical dependency run does not match')
        try:
            import cli_intake
            finding = cli_intake.load_finding(run_dir, finding_id)
        except Exception:
            _bad('historical dependency finding was not found or is invalid')
        finding_version = finding.get('version')
        if not isinstance(finding_version, str) or not finding_version:
            _conflict('historical dependency finding version is invalid')
        state_doc = context.get('state')
        if not isinstance(state_doc, Mapping):
            try:
                state_doc = state.load_state(run_dir / 'state.json')
            except Exception:
                _conflict('historical dependency finding state is invalid')
        evidence_ids = _validated_finding_evidence_ids(
            run_dir, state_doc, finding_id, finding_version)
        if any(ref not in evidence_ids for ref in basis):
            _bad('history binding basis does not reference current finding evidence')
        index = _read_json(run_dir / HISTORY_FILE)
        if (not isinstance(index, Mapping)
                or index.get('schema_version') != HISTORY_VERSION
                or index.get('run_id') != run_id
                or not isinstance(index.get('records'), Mapping)):
            _bad('historical evidence record was not found')
        item = index['records'].get(record_id)
        if not isinstance(item, Mapping):
            _bad('historical evidence record was not found')
        record = load_history(run_dir, record_id)
        digest = _record_id(record)
        if item.get('digest') != digest:
            _conflict('historical evidence content does not match its digest')
        summary_sha256 = _summary_digest(record.get('summary'))
        if summary_sha256 is None:
            _bad('bound historical evidence must provide a summary')
        entry = {
            'finding_id': finding_id, 'finding_version': finding_version,
            'record_id': record_id, 'record_digest': digest,
            'summary_sha256': summary_sha256,
            'source': record['source'], 'version': record['version'],
            'environment': copy.deepcopy(record['environment']),
            'configuration': copy.deepcopy(record['configuration']),
            'run_id': index['run_id'], 'basis': list(basis),
        }
        document = _read_bindings(run_dir)
        if document is None:
            document = {'schema_version': HISTORY_BINDINGS_VERSION,
                        'kind': _BINDING_KIND, 'run_id': run_id,
                        'bindings': []}
        existing = None
        for current in document['bindings']:
            if (current['finding_id'] == finding_id
                    and current['finding_version'] == finding_version
                    and current['record_id'] == record_id):
                existing = current
                break
        if existing is not None:
            if existing != entry:
                _conflict('historical dependency is already bound with different content')
            changed = False
            idempotent = True
        else:
            document['bindings'].append(copy.deepcopy(entry))
            _validate_bindings_document(document, run_id)
            _atomic_write(
                run_dir / HISTORY_BINDINGS_FILE,
                json.dumps(document, sort_keys=True, ensure_ascii=False,
                           indent=1).encode('utf-8'))
            changed = True
            idempotent = False
        reasons = list(comparable(
            record, source_sha256=entry['source'],
            version=finding_version, environment=entry['environment'],
            configuration=entry['configuration'])['reasons'])
        if record.get('version') != finding_version and 'VERSION_DIFFERENT' not in reasons:
            reasons.append('VERSION_DIFFERENT')
        return {
            'run_id': run_id, 'finding_id': finding_id,
            'finding_version': finding_version, 'record_id': record_id,
            'changed': changed, 'idempotent': idempotent,
            'comparable': not reasons, 'reasons': reasons,
        }


def load_history(run_dir, record_id):
    run_dir = Path(run_dir)
    index = _read_json(run_dir / HISTORY_FILE) or {'records': {}}
    item = index.get('records', {}).get(record_id)
    if item is None:
        _bad('historical evidence record was not found')
    path = run_dir / HISTORY_DIR / (item['digest'] + '.json')
    record = _read_json(path)
    if _record_id(record) != item['digest']:
        _conflict('historical evidence content does not match its digest')
    return validate_record(record)


def list_history(run_dir):
    index = _read_json(Path(run_dir) / HISTORY_FILE)
    if index is None:
        return []
    return [{'id': item['id'], 'digest': item['digest'], 'kind': item['kind'],
             'source': item['source'], 'version': item['version'], 'status': item['status']}
            for item in sorted(index.get('records', {}).values(), key=lambda x: (x['source'], x['id']))]


def comparable(record, *, source_sha256=None, version=None, environment=None, configuration=None):
    """Return whether a historical record can be compared to a current run."""
    reasons = []
    if source_sha256 is not None and record.get('source') != source_sha256:
        reasons.append('SOURCE_DIFFERENT')
    if version is not None and record.get('version') != version:
        reasons.append('VERSION_DIFFERENT')
    if environment is not None and record.get('environment') != environment:
        reasons.append('ENVIRONMENT_DIFFERENT')
    if configuration is not None and record.get('configuration') != configuration:
        reasons.append('CONFIGURATION_DIFFERENT')
    return {'comparable': not reasons, 'reasons': reasons}


def history_digest(index):
    """Stable digest of the full history index (including every record)."""
    try:
        raw = json.dumps(index, sort_keys=True, ensure_ascii=False,
                         allow_nan=False, separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, UnicodeError) as exc:
        raise CommandError('STATE_CONFLICT', 'historical evidence index is invalid') from exc
    return hashlib.sha256(raw).hexdigest()


def verdict_history_binding(run_dir, finding_id, finding_version):
    """Return the digest of explicitly bound, complete/comparable dependencies.

    Merely sharing a version never creates a dependency.  Unrelated history
    changes do not stale a verdict.  A malformed or dangling binding raises a
    state conflict instead of being treated as an empty dependency set.
    """
    selected, _evaluations = _selected_dependencies(
        run_dir, finding_id, finding_version)
    if not selected:
        return {'history_digest': None, 'record_ids': []}
    return {
        'history_digest': _dependency_digest(
            finding_id, finding_version, selected),
        'record_ids': [entry['record_id'] for entry in selected],
    }


def bound_history_records(run_dir, finding_id, finding_version):
    """Return the same ordered, comparable records used by verdict binding."""
    selected, _evaluations = _selected_dependencies(
        run_dir, finding_id, finding_version)
    return [load_history(run_dir, entry['record_id']) for entry in selected]


def validate_history(run_dir, add):
    """Validate the isolated history index against its stored records."""
    run_dir = Path(run_dir)
    if (run_dir / HISTORY_FILE).exists():
        index = _read_json(run_dir / HISTORY_FILE)
        if not isinstance(index, dict) or index.get('schema_version') != 1:
            add('history.index', 'HISTORY_INDEX_INVALID',
                'historical evidence index is invalid')
        else:
            for rid, meta in (index.get('records') or {}).items():
                try:
                    record = load_history(run_dir, rid)
                    if _record_id(record) != meta.get('digest'):
                        raise ValueError
                except Exception:
                    add('history.records', 'HISTORY_RECORD_INVALID',
                        'historical evidence record is missing or invalid',
                        record_id=rid)
    if os.path.lexists(run_dir / HISTORY_BINDINGS_FILE):
        try:
            document = _read_bindings(run_dir)
            pairs = sorted({
                (entry['finding_id'], entry['finding_version'])
                for entry in document['bindings']})
            for finding_id, finding_version in pairs:
                _selected_dependencies(
                    run_dir, finding_id, finding_version)
        except Exception:
            add('history.bindings', 'HISTORY_BINDING_INVALID',
                'historical dependency binding is missing or invalid')


__all__ = ['import_history', 'bind_history', 'load_history', 'list_history',
           'validate_record', 'validate_history', 'comparable',
           'HISTORY_VERSION', 'HISTORY_BINDINGS_VERSION']

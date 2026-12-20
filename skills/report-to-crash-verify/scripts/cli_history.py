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
MAX_HISTORY_BYTES = 1024 * 1024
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
    """Return the digest of history and comparable record ids for a finding.

    This binding makes an existing verdict stale when history is added or
    changed.  It never turns a historical PASSED record into current
    dynamic evidence.
    """
    index = _read_json(Path(run_dir) / HISTORY_FILE)
    if index is None:
        return {'history_digest': None, 'record_ids': []}
    if not isinstance(index, dict) or not isinstance(index.get('records'), dict):
        _conflict('historical evidence index is invalid')
    ids = []
    for rid, meta in sorted(index['records'].items()):
        if not isinstance(meta, Mapping) or meta.get('version') != finding_version:
            continue
        ids.append(rid)
    return {'history_digest': history_digest(index), 'record_ids': ids}


def validate_history(run_dir, add):
    """Validate the isolated history index against its stored records."""
    run_dir = Path(run_dir)
    if not (run_dir / HISTORY_FILE).exists():
        return
    index = _read_json(run_dir / HISTORY_FILE)
    if not isinstance(index, dict) or index.get('schema_version') != 1:
        add('history.index', 'HISTORY_INDEX_INVALID', 'historical evidence index is invalid')
        return
    for rid, meta in (index.get('records') or {}).items():
        try:
            record = load_history(run_dir, rid)
            if _record_id(record) != meta.get('digest'):
                raise ValueError
        except Exception:
            add('history.records', 'HISTORY_RECORD_INVALID',
                'historical evidence record is missing or invalid', record_id=rid)


__all__ = ['import_history', 'load_history', 'list_history', 'validate_record',
           'validate_history', 'comparable', 'HISTORY_VERSION']

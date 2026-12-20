"""Bounded collectors for controller-produced engineering-test artifacts.

Only regular non-empty files from an explicit allow-list are read.  Nothing
here runs a target, a compiler, Docker or a network request.  The collectors
return plain data plus content digests; callers archive through ``rtc``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping

MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_ARTIFACTS = 16
ALLOWED_ARTIFACTS = ('run.log', 'sanitizer.log', 'coverage.json')
_COVERAGE_LEVELS = frozenset({
    'full', 'fully_covered', 'target_covered', 'uncovered', 'none',
    'function_only', 'partial', 'unknown',
})
_SANITIZERS = {
    'asan': (re.compile(r'\bAddressSanitizer\b'), re.compile(r'\bAddressSanitizer\b.*\bSUMMARY\b|\bSUMMARY:\s*AddressSanitizer\b')),
    'ubsan': (re.compile(r'\bUndefinedBehaviorSanitizer\b|\bruntime error:'), re.compile(r'\bSUMMARY:\s*UndefinedBehaviorSanitizer\b')),
    'lsan': (re.compile(r'\bLeakSanitizer\b'), re.compile(r'\bSUMMARY:\s*LeakSanitizer\b')),
}


class CollectError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


def _bounded_read(path: str, *, limit: int = MAX_FILE_BYTES) -> bytes:
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_NONBLOCK', 0))
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CollectError('ARTIFACT_UNAVAILABLE', 'artifact is unavailable') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CollectError('ARTIFACT_UNSAFE', 'artifact is not a regular file')
        if info.st_size <= 0:
            raise CollectError('ARTIFACT_EMPTY', 'artifact is empty')
        if info.st_size > limit:
            raise CollectError('ARTIFACT_TOO_LARGE', 'artifact exceeds the size limit')
        with os.fdopen(fd, 'rb') as handle:
            fd = None
            raw = handle.read(limit + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(raw) > limit:
        raise CollectError('ARTIFACT_TOO_LARGE', 'artifact exceeds the size limit')
    if not raw:
        raise CollectError('ARTIFACT_EMPTY', 'artifact is empty')
    return raw


def collect_artifacts(directory: str, *, names=ALLOWED_ARTIFACTS,
                      max_file_bytes: int = MAX_FILE_BYTES,
                      max_total_bytes: int = MAX_TOTAL_BYTES) -> dict:
    """Collect a bounded allow-list from a controller artifact directory.

    Returns ``{'artifacts': {name: bytes}, 'sizes': {...},
    'sha256': {...}}``.  Missing allow-listed artifacts are simply absent;
    callers decide whether required ones (e.g. run.log, coverage.json) exist.
    Unexpected names are never read.
    """
    try:
        root_info = os.lstat(directory)
    except OSError as exc:
        raise CollectError('ARTIFACT_DIRECTORY_UNAVAILABLE', 'artifact directory is unavailable') from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise CollectError('ARTIFACT_UNSAFE', 'artifact directory is not a real directory')
    if any(not isinstance(name, str) or name not in ALLOWED_ARTIFACTS for name in names):
        raise CollectError('ARTIFACT_UNSAFE', 'artifact name is not allow-listed')
    if len(set(names)) != len(names) or len(names) > MAX_ARTIFACTS:
        raise CollectError('ARTIFACT_UNSAFE', 'artifact allow-list is invalid')
    if type(max_file_bytes) is not int or type(max_total_bytes) is not int:
        raise CollectError('ARTIFACT_UNSAFE', 'artifact limits are invalid')
    if max_file_bytes <= 0 or max_total_bytes <= 0:
        raise CollectError('ARTIFACT_UNSAFE', 'artifact limits are invalid')
    artifacts, sizes, digests = {}, {}, {}
    total = 0
    for name in names:
        path = os.path.join(directory, name)
        try:
            raw = _bounded_read(path, limit=max_file_bytes)
        except CollectError as exc:
            if exc.code == 'ARTIFACT_UNAVAILABLE' and not os.path.lexists(path):
                continue
            raise
        total += len(raw)
        if total > max_total_bytes:
            raise CollectError('ARTIFACT_TOO_LARGE', 'artifacts exceed the total size limit')
        artifacts[name] = raw
        sizes[name] = len(raw)
        digests[name] = hashlib.sha256(raw).hexdigest()
    if not artifacts:
        raise CollectError('ARTIFACT_EMPTY', 'no allow-listed artifacts were collected')
    return {'artifacts': artifacts, 'sizes': sizes, 'sha256': digests}


def parse_sanitizer_log(text: str) -> dict:
    """Return detector availability and structured anomaly markers.

    Absence of a detector marker means ``UNAVAILABLE`` (it was not observed),
    not that the detector was enabled.  A report without its trailing
    SUMMARY is ``INCOMPLETE``.  This is a bounded text interpretation only;
    it never produces a verdict.
    """
    if not isinstance(text, str) or not text:
        raise CollectError('ARTIFACT_UNFORMATTED', 'log text is required')
    enabled = set()
    for line in text.splitlines():
        match = re.fullmatch(r'RTC-SANITIZER-ENABLED:\s*(.*)', line.strip())
        if match:
            names = {item.strip() for item in match.group(1).split(',') if item.strip()}
            if not names or not names <= set(_SANITIZERS):
                raise CollectError('ARTIFACT_UNFORMATTED', 'sanitizer enabled declaration is invalid')
            enabled |= names
    detectors = {}
    for name, (marker, summary) in _SANITIZERS.items():
        lines = [line for line in text.splitlines() if marker.search(line)]
        if not lines:
            detectors[name] = {'availability': 'CLEAN' if name in enabled else 'UNAVAILABLE', 'reports': []}
            continue
        complete = bool(summary.search(text))
        detectors[name] = {
            'availability': 'FULL' if complete else 'INCOMPLETE',
            'reports': lines[:32],
        }
    return {'schema_version': 1, 'detectors': detectors}


def parse_coverage_document(raw: bytes | str, *, finding_id: str,
                            test_ids, finding=None) -> dict:
    """Validate a coverage artifact and return a normalized summary.

    Coverage must name this finding and an approved test id, list the target
    lines measured and the subset that was reliably covered.  The level is
    derived from that evidence rather than copied from a caller claim.
    """
    if isinstance(raw, bytes):
        try:
            raw = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise CollectError('COVERAGE_INVALID', 'coverage is not UTF-8') from exc
    if not isinstance(raw, str) or len(raw.encode('utf-8')) > MAX_FILE_BYTES:
        raise CollectError('COVERAGE_INVALID', 'coverage is invalid')
    try:
        doc = json.loads(raw, parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)))
    except (ValueError, TypeError) as exc:
        raise CollectError('COVERAGE_INVALID', 'coverage is not valid JSON') from exc
    if not isinstance(doc, dict) or set(doc) != {
            'schema_version', 'finding_id', 'test_id', 'targets', 'covered', 'complete'}:
        raise CollectError('COVERAGE_INVALID', 'coverage has an invalid shape')
    if type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise CollectError('COVERAGE_INVALID', 'coverage schema version is invalid')
    if doc['finding_id'] != finding_id:
        raise CollectError('COVERAGE_UNRELATED', 'coverage belongs to another finding')
    if not isinstance(doc['test_id'], str) or doc['test_id'] not in test_ids:
        raise CollectError('COVERAGE_UNRELATED', 'coverage test is not approved')
    if type(doc['complete']) is not bool:
        raise CollectError('COVERAGE_INVALID', 'coverage complete flag is invalid')
    for key in ('targets', 'covered'):
        values = doc[key]
        if not isinstance(values, list) or any(not isinstance(item, str) or not item for item in values):
            raise CollectError('COVERAGE_INVALID', 'coverage target list is invalid')
        if len(set(values)) != len(values):
            raise CollectError('COVERAGE_INVALID', 'coverage target list has duplicates')
    if not doc['targets'] or not set(doc['covered']) <= set(doc['targets']):
        raise CollectError('COVERAGE_INVALID', 'coverage targets are invalid')
    if finding is not None:
        paths = {item.get('path') for item in (finding.get('locations') or ())
                 if isinstance(item, Mapping) and isinstance(item.get('path'), str)}
        target_paths = set()
        for target in doc['targets']:
            if not isinstance(target, str) or ':' not in target:
                raise CollectError('COVERAGE_INVALID', 'coverage target must be path:line')
            path, line = target.rsplit(':', 1)
            if not path or not line.isdigit():
                raise CollectError('COVERAGE_INVALID', 'coverage target must be path:line')
            target_paths.add(path)
        if not paths or not (target_paths & paths):
            raise CollectError('COVERAGE_UNRELATED', 'coverage targets do not match finding location')
    if not doc['complete']:
        level = 'partial'
    elif len(doc['covered']) == len(doc['targets']):
        level = 'full'
    elif not doc['covered']:
        level = 'uncovered'
    else:
        level = 'partial'
    return {
        'schema_version': 1, 'finding_id': finding_id, 'test_id': doc['test_id'],
        'targets': list(doc['targets']), 'covered': list(doc['covered']),
        'complete': doc['complete'], 'level': level,
    }


__all__ = [
    'MAX_FILE_BYTES', 'MAX_TOTAL_BYTES', 'MAX_ARTIFACTS', 'ALLOWED_ARTIFACTS',
    'CollectError', 'collect_artifacts', 'parse_sanitizer_log',
    'parse_coverage_document', '_COVERAGE_LEVELS',
]

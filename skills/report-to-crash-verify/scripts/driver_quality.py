"""DQM v1 driver-quality evaluation.

The public entry point is ``evaluate(items, *, conflict=False)``.  It accepts
only an already validated mapping of the fifteen DQM item ids to one of the
four allowed statuses and returns the ``(profile, eligibility)`` pair.  It is
a pure function: it reads no files, clocks, environment, or prior verdicts,
and it never mutates its input.

The module also exposes ``reason_codes(items, *, conflict=False)``, which
collects every quality problem from the raw item mapping in item-number order
so that a hard failure never hides other reasons.  Each blocking or limiting
item contributes ``<item>_<status>``; a justified ``NOT_APPLICABLE`` in G2 is
not a limitation and contributes nothing.  ``conflict=True`` adds
``QUALITY_CONFLICT``.  The returned tuple is sorted.
"""

from collections.abc import Mapping
import hashlib
import json
import re

ALL = frozenset(f'Q{i:02}' for i in range(1, 16))
G0 = frozenset({'Q01', 'Q02', 'Q03', 'Q04', 'Q06'})
G1 = frozenset({'Q07', 'Q11', 'Q12', 'Q13', 'Q14', 'Q15'})
G2 = ALL - G0 - G1
VALID = frozenset({'PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE'})

CONFLICT_REASON = 'QUALITY_CONFLICT'


def _check_items(items):
    """Reject anything other than the complete, allowed quality mapping."""
    if not isinstance(items, Mapping):
        raise ValueError('invalid quality items')
    try:
        keys = set(items)
        values = set(items.values())
    except TypeError:
        raise ValueError('invalid quality items') from None
    if keys != ALL or not values <= VALID:
        raise ValueError('invalid quality items')


def evaluate(items, *, conflict=False):
    """Return ``(profile, eligibility)`` for the validated quality items."""
    _check_items(items)
    eng = {items[key] for key in G0}
    trust = {items[key] for key in G1}
    extra = {items[key] for key in G2}
    if 'FAIL' in eng:
        return 'UNQUALIFIED', 'EXCLUDED'
    if eng != {'PASS'}:
        profile = 'INSUFFICIENT_EVIDENCE'
    elif extra & {'FAIL', 'UNKNOWN'}:
        profile = 'LIMITED'
    else:
        profile = 'QUALIFIED'
    if 'FAIL' in trust:
        return profile, 'EXCLUDED'
    if conflict or trust != {'PASS'} or profile != 'QUALIFIED':
        return profile, 'REVIEW_REQUIRED'
    return profile, 'ELIGIBLE'


def reason_codes(items, *, conflict=False):
    """Return every quality reason code in stable order."""
    _check_items(items)
    codes = []
    for key in sorted(ALL):
        status = items[key]
        if status == 'PASS':
            continue
        if key in G2 and status == 'NOT_APPLICABLE':
            continue
        codes.append(f'{key}_{status}')
    if conflict:
        codes.append(CONFLICT_REASON)
    return tuple(sorted(codes))


POLICY = 'dqm-v1'
ROLES = frozenset({'IN_SCOPE', 'FIXED', 'UNKNOWN', 'CONFLICT'})
_DIGEST = re.compile(r'^[0-9a-f]{64}$')
_ENGINEERING_KEYS = frozenset({
    'schema_version', 'policy', 'finding_id', 'version', 'driver_ref',
    'driver_sha256', 'items',
})
_DRIVER_FILE_KEYS = frozenset({'ref', 'sha256'})
_QUALITY_KEYS = frozenset({
    'policy', 'driver_ref', 'engineering_ref', 'engineering_sha256',
    'dynamic_record_id', 'observations', 'scope',
})
_ITEM_KEYS = frozenset({'id', 'status', 'refs', 'reason'})


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _shape(value, keys):
    if not isinstance(value, Mapping) or set(value) != keys:
        raise ValueError('invalid quality evidence shape')


def _artifacts_map(artifacts):
    if isinstance(artifacts, Mapping):
        return dict(artifacts)
    return dict(artifacts)


def _check_item(item, expected, declared, archived=()):
    if (not isinstance(item, Mapping)
            or not _ITEM_KEYS <= set(item)
            or not set(item) <= _ITEM_KEYS | {'zero_byte_refs'}):
        raise ValueError('invalid quality evidence shape')
    if item['id'] != expected:
        raise ValueError('invalid quality item id')
    if item['status'] not in VALID:
        raise ValueError('invalid quality item status')
    refs = item['refs']
    if (not isinstance(refs, list) or len(refs) > 16
            or any(not isinstance(ref, str) or ref not in declared
                   for ref in refs)
            or len(set(refs)) != len(refs)):
        raise ValueError('invalid quality item refs')
    reason = item['reason']
    if (not isinstance(reason, str) or not reason.strip()
            or len(reason) > 1024):
        raise ValueError('invalid quality item reason')
    if item['status'] != 'UNKNOWN' and not refs:
        raise ValueError('quality item lacks evidence refs')
    empty_refs = item.get('zero_byte_refs', [])
    if (not isinstance(empty_refs, list) or len(empty_refs) > 16
            or len(set(empty_refs)) != len(empty_refs)):
        raise ValueError('invalid zero-byte observation refs')
    for ref in empty_refs:
        if (not isinstance(ref, str) or not ref or len(ref) > 240
                or re.fullmatch(r'[A-Za-z0-9._/-]+', ref) is None
                or ref.startswith('/')
                or any(part in ('', '.', '..') for part in ref.split('/'))
                or ref in declared or ref in archived):
            raise ValueError('invalid zero-byte observation ref')


def validate_extension(record, artifacts):
    """Validate the embedded quality protocol against already read bytes."""
    extensions = record.get('extensions')
    if not isinstance(extensions, Mapping) or 'driver_quality_v1' not in extensions:
        return None
    if 'dynamic' not in record:
        raise ValueError('quality evidence requires a dynamic record')
    quality = extensions['driver_quality_v1']
    _shape(quality, _QUALITY_KEYS)
    if (quality['policy'] != POLICY
            or quality['dynamic_record_id'] != record.get('id')):
        raise ValueError('quality evidence identity mismatch')
    declared = record.get('refs')
    if (not isinstance(declared, list)
            or any(not isinstance(ref, str) for ref in declared)):
        raise ValueError('invalid record refs')
    declared = set(declared)
    driver_ref = quality['driver_ref']
    engineering_ref = quality['engineering_ref']
    if (not isinstance(driver_ref, str)
            or not isinstance(engineering_ref, str)
            or driver_ref == engineering_ref
            or driver_ref not in declared or engineering_ref not in declared):
        raise ValueError('quality evidence refs are invalid')
    raw = _artifacts_map(artifacts)
    if driver_ref not in raw or engineering_ref not in raw:
        raise ValueError('quality evidence artifacts are missing')
    digest = quality['engineering_sha256']
    if (not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None
            or digest != _sha(raw[engineering_ref])):
        raise ValueError('engineering opinion digest mismatch')
    try:
        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate JSON field')
                result[key] = value
            return result
        opinion = json.loads(
            raw[engineering_ref].decode('utf-8'),
            object_pairs_hook=unique_pairs)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('engineering opinion is invalid JSON') from None
    if (not isinstance(opinion, Mapping)
            or not _ENGINEERING_KEYS <= set(opinion)
            or not set(opinion) <= _ENGINEERING_KEYS | {'driver_files'}):
        raise ValueError('invalid engineering opinion shape')
    if (type(opinion['schema_version']) is not int
            or opinion['schema_version'] != 1
            or opinion['policy'] != POLICY
            or opinion['finding_id'] != record.get('finding_id')
            or opinion['version'] != record.get('version')
            or opinion['driver_ref'] != driver_ref
            or not isinstance(opinion['driver_sha256'], str)
            or _DIGEST.fullmatch(opinion['driver_sha256']) is None
            or opinion['driver_sha256'] != _sha(raw[driver_ref])):
        raise ValueError('engineering opinion identity mismatch')
    driver_files = opinion.get('driver_files')
    if driver_files is not None:
        if (not isinstance(driver_files, list) or not driver_files
                or len(driver_files) > 32):
            raise ValueError('invalid driver file bundle')
        seen = []
        for entry in driver_files:
            if (not isinstance(entry, Mapping)
                    or set(entry) != _DRIVER_FILE_KEYS
                    or not isinstance(entry['ref'], str)
                    or entry['ref'] not in declared
                    or entry['ref'] not in raw
                    or not isinstance(entry['sha256'], str)
                    or _DIGEST.fullmatch(entry['sha256']) is None
                    or entry['sha256'] != _sha(raw[entry['ref']])):
                raise ValueError('driver file bundle does not match archived bytes')
            seen.append(entry['ref'])
        if (seen != sorted(set(seen))
                or driver_ref not in seen
                or dict((entry['ref'], entry['sha256'])
                        for entry in driver_files).get(driver_ref)
                != opinion['driver_sha256']):
            raise ValueError('driver file bundle does not bind primary driver')
    eng_items = opinion['items']
    expected_eng = frozenset(f'Q{i:02}' for i in range(1, 7))
    if not isinstance(eng_items, list) or len(eng_items) != len(expected_eng):
        raise ValueError('engineering opinion item count mismatch')
    seen_eng = set()
    for item in eng_items:
        if (not isinstance(item, Mapping)
                or not isinstance(item.get('id'), str)
                or item.get('id') not in expected_eng
                or item['id'] in seen_eng):
            raise ValueError('engineering opinion item id mismatch')
        _check_item(item, item['id'], declared, raw)
        seen_eng.add(item['id'])
    obs = quality['observations']
    expected_obs = frozenset(f'Q{i:02}' for i in range(7, 16))
    if not isinstance(obs, list) or len(obs) != len(expected_obs):
        raise ValueError('observation item count mismatch')
    seen_obs = set()
    for item in obs:
        if (not isinstance(item, Mapping)
                or not isinstance(item.get('id'), str)
                or item.get('id') not in expected_obs
                or item['id'] in seen_obs):
            raise ValueError('observation item id mismatch')
        _check_item(item, item['id'], declared, raw)
        seen_obs.add(item['id'])
    scope = quality['scope']
    _shape(scope, frozenset({'role', 'refs'}))
    if (scope['role'] not in ROLES
            or not isinstance(scope['refs'], list) or not scope['refs']
            or len(scope['refs']) > 16 or len(set(scope['refs'])) != len(scope['refs'])
            or any(not isinstance(ref, str) or ref not in declared
                   for ref in scope['refs'])):
        raise ValueError('quality scope is invalid')
    statuses = {entry['id']: entry['status']
                for entry in list(eng_items) + list(obs)}
    conflict = scope['role'] != 'IN_SCOPE'
    profile, eligibility = evaluate(statuses, conflict=conflict)
    codes = set(reason_codes(statuses, conflict=conflict))
    if conflict:
        codes.add('QUALITY_SCOPE_' + scope['role'])
    # Bind both the decision inputs and the archived bytes they cite.  The
    # extension alone cannot detect a changed observation log at the same ref.
    # Nested dynamic.log_refs/coverage refs may not also appear in top-level
    # refs, but the manifest still archives them. Bind every read artifact.
    artifact_hashes = {ref: _sha(raw[ref]) for ref in sorted(raw)}
    binding = _sha(json.dumps({
        'quality': quality, 'artifacts': artifact_hashes,
    }, ensure_ascii=True, sort_keys=True,
        separators=(',', ':')).encode('ascii'))
    return {
        'policy': POLICY,
        'profile': profile,
        'eligibility': eligibility,
        'reasons': sorted(codes),
        'binding_sha256': binding,
        'role': scope['role'],
    }

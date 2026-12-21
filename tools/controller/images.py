"""Offline image identity, approval recipes and local preparation model (v0.3).

Trusted-controller-side module.  This task implements only deterministic
identity keys, a reviewed data catalog, a trusted *local* image store lookup
and a simulated L2 preparation flow.  It never imports a Docker client, never
opens a socket, never spawns a process and never pulls an image.  No real
image is built or claimed to exist here; Task 5 replaces the offline backend
with real Docker lifecycle handling.

Public API
----------
``ImageError(ValueError)``
    Stable ``code`` and short fixed message for invalid catalogs/requests/
    stores.  Raw paths and parser diagnostics are never embedded.
``CacheKeys``
    Immutable result with ``image_key``, ``build_key``, ``test_key`` and
    ``unavailable`` reason codes.  A key is ``None`` whenever a required
    input/digest is missing or unknown; no placeholder is ever hashed.
``derive_keys(...) -> CacheKeys``
    Compose the three cache identities using Task 1's canonical JSON digest
    (:func:`execution_plan._canonical_bytes`):

    * image key = canonical digest of base image digest, platform,
      validated toolchain, locked dependency digest, recipe id/version and the
      complete normalized dependency pin set (``id``/``version``/``digest``).
      Changing any catalog pin therefore changes image identity even when the
      catalog's ``lock_digest`` string is left unchanged.  It excludes all
      project source and test information.
    * build key = canonical digest of image key, project identity, source
      snapshot digest and build configuration.
    * test key = canonical digest of build key, sorted test ID set, selected
      profiles, detector versions, environment and collector versions.

``load_catalog(path=None) -> dict`` / ``validate_catalog(value) -> dict`` /
``catalog_digest(catalog) -> str``
    Strict, closed validation of the maintainer-reviewed data catalog
    (bundled at ``tools/images/catalog.json``).  A catalog has pinned base
    images (``gcc``/``aarch64-linux-gnu-gcc`` toolchains, immutable digests,
    base lock digests) and approved extension recipes for ``linux/amd64``
    and ``linux/arm64`` with allowlisted network sources and locked
    dependency IDs/digests.  It accepts no Dockerfile, command, script or
    project-supplied build instructions.
``resolve_recipe(catalog, *, recipe_id, platform=None) -> dict``
    Resolve one approved recipe+base into identity data (base digest,
    platform, toolchain, lock digest, recipe id/version, allowed sources,
    locked dependencies) plus its derived ``image_key``.  The recipe ids and
    platform objects match ``execution_plan`` catalog values.  Unknown or
    ambiguous recipes/platforms raise ``IMAGE_RECIPE_UNAVAILABLE``.
``build_prepare_request(catalog, *, recipe_id, platform=None, sources=None,
dependencies=None) -> dict``
    Build a closed data-only L2 preparation request.  ``sources`` is limited
    to the recipe's allowlisted hosts and ``dependencies`` to its locked IDs
    (``None`` selects the full approved recipe scope).  The request records
    ``approval: {required: true, status: NOT_REQUESTED, level: L2}`` and can
    never self-approve.  Unknown fields such as Dockerfile/command/project
    paths are rejected by :func:`validate_prepare_request`.
``validate_prepare_request(value, *, catalog=None) -> dict`` /
``prepare_request_digest(request, *, catalog=None) -> str``
    Validate structural/canonical rules and, with a catalog, re-resolve the
    approved recipe and verify every pinned field and scope subset.
``LocalImageStore(root)``
    Controller-owned local store (no daemon/network/pull).  Records live at
    ``images/<digest-hex>/record.json`` with extension layer bytes at
    ``images/<digest-hex>/layers/<layer-digest-hex>.layer``.  Every lookup
    verifies canonical ``record_digest``, identity fields, simulated final
    digest and layer bytes; any corrupt/unexpected entry yields
    ``status: CACHE_CORRUPT`` with ``digest: None``.  ``lookup(...)`` and
    ``lookup_recipe(catalog, ...)`` search prepared extension images;
    ``lookup_base(catalog, base_id)`` verifies a catalog-pinned base record.
    ``install_base(catalog, base_id)`` explicitly installs one offline
    synthetic base fixture (idempotent; never overwrites existing data).
    ``lookup_local(store, catalog, ...)`` is the module-level convenience.
``ImageBackendError(ValueError)``
    Stable failure raised by an injected trusted builder backend, one of
    ``EGRESS_DENIED``, ``BUILD_FAILED`` or ``BACKEND_UNAVAILABLE``.
``prepare_image(request, *, catalog=None, store, builder=None,
max_layer_bytes=MAX_LAYER_BYTES) -> dict``
    Offline L2 preparation model for two layers (verified local base +
    project extension).  A verified cached extension is ``REUSED`` without
    invoking the builder.  Otherwise the injected ``builder`` (implementing
    ``build_extension(*, request, recipe, base) -> bytes``) is called; no
    real builder is shipped.  Success publishes a new atomic record (including
    the complete approved dependency pin set and ``image_key``) and returns
    ``PREPARED`` with the verified simulated digest.  Image identity and cache
    reuse are deliberately keyed by the full reviewed recipe/pin set, not by a
    request's narrower ``sources``/``dependencies`` subset: a verified image
    built for the same full recipe and pins may be shared even when a later
    request selects fewer sources or dependencies, while that subset still
    bounds what an actual preparation invocation or approval may request.
    Failures return
    ``EGRESS_DENIED``, ``BUILD_FAILED``, ``BACKEND_UNAVAILABLE``,
    ``BASE_UNAVAILABLE``, ``CACHE_CORRUPT`` or ``CACHE_WRITE_FAILED`` with
    ``digest: None`` and leave the store byte-for-byte untouched; an image
    publish whose directory fsync fails is rolled back when possible.

Offline-model limitations
-------------------------
The bundled catalog pins are synthetic offline fixture digests, not claims
that a real Docker image exists.  The extension final digest is a simulated
canonical digest (identity + extension layer bytes), not a Docker registry
digest.  ``record_digest`` detects accidental or naive cache corruption; it
is not an HMAC/signature against an adversary who can rewrite the
controller-owned store and recompute digests.  Real digest verification and
isolation belong to the later Docker backend/controller tasks.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import execution_plan as _execution_plan


IMAGE_KEY_KIND = 'rtc-image-cache-key'
BUILD_KEY_KIND = 'rtc-build-cache-key'
TEST_KEY_KIND = 'rtc-test-cache-key'
IMAGE_KEY_VERSION = 1
BUILD_KEY_VERSION = 1
TEST_KEY_VERSION = 1
CATALOG_SCHEMA_VERSION = 1
IMAGE_RECORD_VERSION = 1
IMAGE_RECORD_KIND = 'rtc-local-image-record'
PREPARE_REQUEST_SCHEMA_VERSION = 1
PREPARE_REQUEST_KIND = 'rtc-image-prepare-request'
MAX_CATALOG_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_LAYER_BYTES = 256 * 1024 * 1024
DEFAULT_CATALOG_PATH = (Path(__file__).resolve().parents[1] / 'images'
                        / 'catalog.json')
BACKEND_FAILURE_CODES = ('EGRESS_DENIED', 'BUILD_FAILED',
                         'BACKEND_UNAVAILABLE')

_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_PROJECT_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_IDENTIFIER_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
_HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
_NETWORK_RE = re.compile(r'[a-z0-9][a-z0-9.-]{0,253}(?::[0-9]{1,5})?\Z')
_VERSION_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z')
_PLACEHOLDER_METADATA = frozenset({
    'unbound', 'unknown', 'latest', 'placeholder', 'tbd', 'n/a', 'na', 'null',
})
_PLATFORMS = (('linux', 'amd64'), ('linux', 'arm64'))
_PROFILE_NAMES = _execution_plan.PROFILE_NAMES
_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
_CATALOG_KEYS = frozenset({
    'schema_version', 'catalog_version', 'bases', 'recipes',
})
_BASE_KEYS = frozenset({
    'id', 'platform', 'digest', 'toolchain', 'lock_digest',
    'recipe_version',
})
_RECIPE_KEYS = frozenset({
    'id', 'version', 'base_id', 'platform', 'lock_digest',
    'allowed_sources', 'dependencies',
})
_DEPENDENCY_KEYS = frozenset({'id', 'version', 'digest'})
_TOOLCHAIN_KEYS = frozenset({'name', 'version'})
_REQUEST_KEYS = frozenset({
    'schema_version', 'kind', 'level', 'recipe_id', 'recipe_version',
    'base_id', 'base_digest', 'platform', 'toolchain', 'lock_digest',
    'image_key', 'sources', 'dependencies', 'approval',
})
_APPROVAL_KEYS = frozenset({'required', 'status', 'level'})
_BASE_RECORD_KEYS = frozenset({
    'schema_version', 'kind', 'role', 'base_id', 'base_digest', 'digest',
    'platform', 'toolchain', 'lock_digest', 'recipe_version', 'layers',
    'record_digest',
})
_EXTENSION_RECORD_KEYS = frozenset({
    'schema_version', 'kind', 'role', 'recipe_id', 'recipe_version',
    'base_id', 'base_digest', 'image_key', 'digest', 'platform', 'toolchain',
    'lock_digest', 'dependencies', 'layers', 'record_digest',
})
_BASE_LAYER_KEYS = frozenset({'kind', 'base_id', 'digest'})
_EXTENSION_LAYER_KEYS = frozenset({
    'kind', 'digest', 'recipe_id', 'recipe_version', 'dependencies',
    'sources',
})


class ImageError(ValueError):
    """Stable controller-side image error with a short caller-safe message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]+', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ImageError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _canonical_digest(value):
    try:
        raw = _execution_plan._canonical_bytes(value)
    except Exception:
        raise ImageError('IMAGE_IDENTITY_INVALID',
                         'image identity data cannot be canonicalized') from None
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _is_digest(value):
    return isinstance(value, str) and _DIGEST_RE.fullmatch(value) is not None


def _safe_copy(value):
    """Return ``(ok, copy)`` for JSON-safe data without mutating it."""
    try:
        return True, _execution_plan._json_safe_copy(value)
    except (TypeError, ValueError, RecursionError, OverflowError):
        return False, None


def _normalize_platform(value):
    if not isinstance(value, dict) and not hasattr(value, 'items'):
        return None
    try:
        keys = set(value)
        if keys != {'os', 'architecture'}:
            return None
        pair = (value['os'], value['architecture'])
    except (TypeError, ValueError):
        return None
    if any(not isinstance(part, str) for part in pair) or pair not in _PLATFORMS:
        return None
    return {'os': pair[0], 'architecture': pair[1]}


def _valid_metadata_value(value):
    """Reject empty containers, blank strings and obvious placeholders."""
    if value is None:
        return False
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        stripped = value.strip()
        return (bool(stripped)
                and stripped.lower() not in _PLACEHOLDER_METADATA)
    if isinstance(value, list):
        return bool(value) and all(_valid_metadata_value(item) for item in value)
    if isinstance(value, dict):
        return bool(value) and all(
            isinstance(key, str) and _valid_metadata_value(key)
            and _valid_metadata_value(item)
            for key, item in value.items())
    return False


def _normalize_toolchain(value):
    """Require a complete, pinned ``{name, version}`` toolchain identity."""
    if not isinstance(value, Mapping):
        return False, None
    ok, copied = _safe_copy(value)
    if not ok or not isinstance(copied, dict) or set(copied) != _TOOLCHAIN_KEYS:
        return False, None
    name = copied['name']
    version = copied['version']
    if (not isinstance(name, str)
            or _IDENTIFIER_RE.fullmatch(name) is None
            or not _valid_metadata_value(name)):
        return False, None
    if (not isinstance(version, str)
            or _VERSION_RE.fullmatch(version) is None
            or not _valid_metadata_value(version)):
        return False, None
    return True, {'name': name, 'version': version}


def _normalize_recipe_id(value):
    """``None`` is an explicitly absent optional recipe id."""
    if value is None:
        return True, None
    if (isinstance(value, str)
            and _IDENTIFIER_RE.fullmatch(value) is not None
            and _valid_metadata_value(value)):
        return True, value
    return False, None


def _normalize_recipe_version(value):
    if type(value) is int:
        if value >= 1:
            return True, value
        return False, None
    if (isinstance(value, str) and len(value) <= 128
            and _valid_metadata_value(value)):
        return True, value
    return False, None


def _normalize_dependency_pins(value):
    """Validate full recipe dependency pins; ``None`` means legacy no pins."""
    if value is None:
        return True, []
    if (not isinstance(value, (list, tuple))
            or isinstance(value, (str, bytes, bytearray))):
        return False, None
    pins = []
    seen = set()
    for item in value:
        if not isinstance(item, Mapping):
            return False, None
        ok, copied = _safe_copy(item)
        if not ok or not isinstance(copied, dict) or set(copied) != _DEPENDENCY_KEYS:
            return False, None
        dep_id = copied['id']
        version = copied['version']
        digest = copied['digest']
        if (not isinstance(dep_id, str)
                or _IDENTIFIER_RE.fullmatch(dep_id) is None
                or not _valid_metadata_value(dep_id)
                or dep_id in seen):
            return False, None
        if (not isinstance(version, str)
                or _VERSION_RE.fullmatch(version) is None
                or not _valid_metadata_value(version)):
            return False, None
        if not _is_digest(digest):
            return False, None
        seen.add(dep_id)
        pins.append({'id': dep_id, 'version': version, 'digest': digest})
    pins.sort(key=lambda dep: dep['id'])
    return True, pins


def _normalize_test_ids(value):
    if (not isinstance(value, (list, tuple))
            or isinstance(value, (str, bytes, bytearray)) or not value):
        return None
    seen = set()
    for item in value:
        if not isinstance(item, str) or _IDENTIFIER_RE.fullmatch(item) is None:
            return None
        if item in seen:
            return None
        seen.add(item)
    return sorted(seen)


def _normalize_profiles(value):
    if isinstance(value, str):
        items = [value]
    elif (isinstance(value, (list, tuple))
          and not isinstance(value, (str, bytes, bytearray)) and value):
        items = list(value)
    else:
        return None
    seen = set()
    for item in items:
        if not isinstance(item, str) or item not in _PROFILE_NAMES:
            return None
        if item in seen:
            return None
        seen.add(item)
    return sorted(seen)


@dataclass(frozen=True)
class CacheKeys:
    """Image/build/test cache keys; ``None`` means "do not cache/reuse"."""

    image_key: Any
    build_key: Any
    test_key: Any
    unavailable: tuple = ()

    @property
    def image_available(self):
        return self.image_key is not None

    @property
    def build_available(self):
        return self.build_key is not None

    @property
    def test_available(self):
        return self.test_key is not None

    def as_dict(self):
        return {
            'image_key': self.image_key,
            'build_key': self.build_key,
            'test_key': self.test_key,
            'unavailable': list(self.unavailable),
        }


def derive_keys(*, base_digest=None, platform=None, toolchain=None,
                lock_digest=None, recipe_version=None, recipe_id=None,
                dependencies=None,
                project_id=None, source_sha256=None, build_config=None,
                test_ids=None, profiles=None, detectors=None, environment=None,
                collectors=None, project_recipe_identity=None):
    """Derive domain-separated image/build/test cache keys (never fake)."""
    reasons = []
    base_ok = _is_digest(base_digest)
    if not base_ok:
        reasons.append('IMAGE_BASE_DIGEST_UNKNOWN')
    normalized_platform = _normalize_platform(platform)
    if normalized_platform is None:
        reasons.append('IMAGE_PLATFORM_UNKNOWN')
    toolchain_ok, normalized_toolchain = _normalize_toolchain(toolchain)
    if not toolchain_ok:
        reasons.append('IMAGE_TOOLCHAIN_UNKNOWN')
    lock_ok = _is_digest(lock_digest)
    if not lock_ok:
        reasons.append('IMAGE_LOCK_DIGEST_UNKNOWN')
    recipe_id_ok, normalized_recipe_id = _normalize_recipe_id(recipe_id)
    if not recipe_id_ok:
        reasons.append('IMAGE_RECIPE_ID_UNKNOWN')
    version_ok, normalized_version = _normalize_recipe_version(recipe_version)
    if not version_ok:
        reasons.append('IMAGE_RECIPE_VERSION_UNKNOWN')
    pins_ok, normalized_dependencies = _normalize_dependency_pins(dependencies)
    if not pins_ok:
        reasons.append('IMAGE_DEPENDENCIES_UNKNOWN')
    if reasons:
        return CacheKeys(None, None, None, tuple(reasons))
    image_body = {
        'kind': IMAGE_KEY_KIND,
        'version': IMAGE_KEY_VERSION,
        'base_digest': base_digest,
        'platform': normalized_platform,
        'toolchain': normalized_toolchain,
        'lock_digest': lock_digest,
        'recipe_id': normalized_recipe_id,
        'recipe_version': normalized_version,
        'dependencies': normalized_dependencies,
    }
    image_key = _canonical_digest(image_body)

    if not isinstance(project_id, str) or _PROJECT_ID_RE.fullmatch(project_id) is None:
        reasons.append('BUILD_PROJECT_ID_UNKNOWN')
    if not _is_digest(source_sha256):
        reasons.append('BUILD_SOURCE_DIGEST_UNKNOWN')
    config_ok, normalized_config = (False, None)
    if build_config is not None:
        copied_ok, copied_config = _safe_copy(build_config)
        if (copied_ok and isinstance(copied_config, dict)
                and _valid_metadata_value(copied_config)):
            # Verify it is canonicalizable as part of a key body.
            try:
                _execution_plan._canonical_bytes(copied_config)
            except Exception:
                pass
            else:
                config_ok, normalized_config = True, copied_config
    if not config_ok:
        reasons.append('BUILD_CONFIG_UNKNOWN')
    normalized_project_recipe = None
    if project_recipe_identity is not None:
        copied_ok, copied_identity = _safe_copy(project_recipe_identity)
        if (copied_ok and isinstance(copied_identity, dict)
                and set(copied_identity) == {
                    'recipe_id', 'version', 'commands_digest'}
                and isinstance(copied_identity.get('recipe_id'), str)
                and _IDENTIFIER_RE.fullmatch(copied_identity['recipe_id']) is not None
                and type(copied_identity.get('version')) is int
                and copied_identity['version'] >= 1
                and isinstance(copied_identity.get('commands_digest'), str)
                and _HEX64_RE.fullmatch(copied_identity['commands_digest']) is not None):
            try:
                _execution_plan._canonical_bytes(copied_identity)
            except Exception:
                pass
            else:
                normalized_project_recipe = copied_identity
        if normalized_project_recipe is None:
            reasons.append('PROJECT_RECIPE_UNKNOWN')
    if reasons:
        return CacheKeys(image_key, None, None, tuple(reasons))
    build_body = {
        'kind': BUILD_KEY_KIND,
        'version': BUILD_KEY_VERSION,
        'image_key': image_key,
        'project_id': project_id,
        'source_sha256': source_sha256,
        'build_config': normalized_config,
    }
    if normalized_project_recipe is not None:
        # Project recipe identity is deliberately optional for Task-4 callers
        # that key only image/source/build inputs, but always supplied by the
        # Task-6 job path; changing recipe version or fixed commands then
        # invalidates both build and (transitively) test cache keys.
        build_body['project_recipe'] = normalized_project_recipe
    build_key = _canonical_digest(build_body)

    normalized_test_ids = _normalize_test_ids(test_ids)
    if normalized_test_ids is None:
        reasons.append('TEST_IDS_UNKNOWN')
    normalized_profiles = _normalize_profiles(profiles)
    if normalized_profiles is None:
        reasons.append('TEST_PROFILES_UNKNOWN')
    optional = {}
    for label, value, reason in (
            ('detectors', detectors, 'TEST_DETECTORS_UNKNOWN'),
            ('environment', environment, 'TEST_ENVIRONMENT_UNKNOWN'),
            ('collectors', collectors, 'TEST_COLLECTORS_UNKNOWN')):
        if value is None:
            reasons.append(reason)
            continue
        ok, copied = _safe_copy(value)
        if not (ok and isinstance(copied, (dict, list, str))
                and _valid_metadata_value(copied)):
            ok = False
        if ok:
            try:
                _execution_plan._canonical_bytes(copied)
            except Exception:
                ok = False
        if not ok:
            reasons.append(reason)
            continue
        optional[label] = copied
    if reasons:
        return CacheKeys(image_key, build_key, None, tuple(reasons))
    test_body = {
        'kind': TEST_KEY_KIND,
        'version': TEST_KEY_VERSION,
        'build_key': build_key,
        'test_ids': normalized_test_ids,
        'profiles': normalized_profiles,
        'detectors': optional['detectors'],
        'environment': optional['environment'],
        'collectors': optional['collectors'],
    }
    test_key = _canonical_digest(test_body)
    return CacheKeys(image_key, build_key, test_key, ())


# ---------------------------------------------------------------------------
# Approved catalog and recipes
# ---------------------------------------------------------------------------

def _safe_mapping(value, code, label):
    ok, copied = _safe_copy(value)
    if not ok or not isinstance(copied, dict):
        raise ImageError(code, label + ' must be a JSON object')
    return copied


def _bad_catalog(message):
    return ImageError('IMAGE_CATALOG_INVALID', message)


def _catalog_toolchain(value):
    if not isinstance(value, Mapping):
        raise _bad_catalog('catalog toolchain must be an object')
    ok, copied = _safe_copy(value)
    if not ok or set(copied) != _TOOLCHAIN_KEYS:
        raise _bad_catalog('catalog toolchain has missing or unknown fields')
    name = copied['name']
    version = copied['version']
    if not isinstance(name, str) or _IDENTIFIER_RE.fullmatch(name) is None:
        raise _bad_catalog('catalog toolchain name is invalid')
    if not isinstance(version, str) or _VERSION_RE.fullmatch(version) is None:
        raise _bad_catalog('catalog toolchain version is invalid')
    if not _valid_metadata_value(name) or not _valid_metadata_value(version):
        raise _bad_catalog('catalog toolchain identity is incomplete')
    return {'name': name, 'version': version}


def _catalog_platform(value):
    if not isinstance(value, Mapping):
        raise _bad_catalog('catalog platform must be an object')
    ok, copied = _safe_copy(value)
    if not ok or set(copied) != {'os', 'architecture'}:
        raise _bad_catalog('catalog platform has missing or unknown fields')
    normalized = _normalize_platform(copied)
    if normalized is None:
        raise _bad_catalog('catalog platform is not supported')
    return normalized


def validate_catalog(value):
    """Validate the reviewed image catalog; return a fresh canonical copy."""
    raw = _safe_mapping(value, 'IMAGE_CATALOG_INVALID', 'image catalog')
    if set(raw) != _CATALOG_KEYS:
        raise _bad_catalog('image catalog has missing or unknown fields')
    if type(raw['schema_version']) is not int or raw['schema_version'] != CATALOG_SCHEMA_VERSION:
        raise _bad_catalog('unsupported image catalog schema_version')
    catalog_version = raw['catalog_version']
    if type(catalog_version) is not int or catalog_version < 1:
        raise _bad_catalog('catalog_version must be a positive integer')
    bases_raw = raw['bases']
    if not isinstance(bases_raw, list) or not bases_raw:
        raise _bad_catalog('image catalog must contain approved base images')
    bases = {}
    for item in bases_raw:
        if not isinstance(item, Mapping):
            raise _bad_catalog('base image entry must be an object')
        ok, copied = _safe_copy(item)
        if not ok or set(copied) != _BASE_KEYS:
            raise _bad_catalog('base image entry has missing or unknown fields')
        base_id = copied['id']
        if (not isinstance(base_id, str)
                or _IDENTIFIER_RE.fullmatch(base_id) is None
                or not _valid_metadata_value(base_id)):
            raise _bad_catalog('base image id is invalid')
        if base_id in bases:
            raise _bad_catalog('base image ids must be unique')
        platform = _catalog_platform(copied['platform'])
        digest = copied['digest']
        if not _is_digest(digest):
            raise _bad_catalog('base image digest must be a pinned sha256 digest')
        lock_digest = copied['lock_digest']
        if not _is_digest(lock_digest):
            raise _bad_catalog('base image lock_digest must be a sha256 digest')
        version_ok, recipe_version = _normalize_recipe_version(copied['recipe_version'])
        if not version_ok:
            raise _bad_catalog('base image recipe_version is invalid')
        bases[base_id] = {
            'id': base_id,
            'platform': platform,
            'digest': digest,
            'toolchain': _catalog_toolchain(copied['toolchain']),
            'lock_digest': lock_digest,
            'recipe_version': recipe_version,
        }
    recipes_raw = raw['recipes']
    if not isinstance(recipes_raw, list) or not recipes_raw:
        raise _bad_catalog('image catalog must contain approved recipes')
    recipes = []
    seen_recipes = set()
    for item in recipes_raw:
        if not isinstance(item, Mapping):
            raise _bad_catalog('recipe entry must be an object')
        ok, copied = _safe_copy(item)
        if not ok or set(copied) != _RECIPE_KEYS:
            raise _bad_catalog('recipe entry has missing or unknown fields')
        recipe_id = copied['id']
        if (not isinstance(recipe_id, str)
                or _IDENTIFIER_RE.fullmatch(recipe_id) is None
                or not _valid_metadata_value(recipe_id)):
            raise _bad_catalog('recipe id is invalid')
        version_ok, version = _normalize_recipe_version(copied['version'])
        if not version_ok:
            raise _bad_catalog('recipe version is invalid')
        base_id = copied['base_id']
        if not isinstance(base_id, str) or base_id not in bases:
            raise _bad_catalog('recipe references an unknown base image')
        platform = _catalog_platform(copied['platform'])
        if platform != bases[base_id]['platform']:
            raise _bad_catalog('recipe platform does not match its base image')
        lock_digest = copied['lock_digest']
        if not _is_digest(lock_digest):
            raise _bad_catalog('recipe lock_digest must be a sha256 digest')
        sources_raw = copied['allowed_sources']
        if not isinstance(sources_raw, list) or not sources_raw:
            raise _bad_catalog('recipe allowed_sources must be a non-empty array')
        sources_seen = set()
        for source in sources_raw:
            if not isinstance(source, str) or _NETWORK_RE.fullmatch(source) is None:
                raise _bad_catalog('recipe allowed source is invalid')
            if source in sources_seen:
                raise _bad_catalog('recipe allowed sources must be unique')
            sources_seen.add(source)
        deps_raw = copied['dependencies']
        if not isinstance(deps_raw, list) or not deps_raw:
            raise _bad_catalog('recipe dependencies must be a non-empty array')
        dependencies = []
        dependency_ids = set()
        for dependency in deps_raw:
            if not isinstance(dependency, Mapping):
                raise _bad_catalog('recipe dependency must be an object')
            dep_ok, dep = _safe_copy(dependency)
            if not dep_ok or set(dep) != _DEPENDENCY_KEYS:
                raise _bad_catalog('recipe dependency has missing or unknown fields')
            dep_id = dep['id']
            if (not isinstance(dep_id, str)
                    or _IDENTIFIER_RE.fullmatch(dep_id) is None
                    or not _valid_metadata_value(dep_id)):
                raise _bad_catalog('recipe dependency id is invalid')
            if dep_id in dependency_ids:
                raise _bad_catalog('recipe dependency ids must be unique')
            dependency_ids.add(dep_id)
            dep_version = dep['version']
            if (not isinstance(dep_version, str)
                    or _VERSION_RE.fullmatch(dep_version) is None
                    or not _valid_metadata_value(dep_version)):
                raise _bad_catalog('recipe dependency version is invalid')
            dep_digest = dep['digest']
            if not _is_digest(dep_digest):
                raise _bad_catalog('recipe dependency digest must be pinned')
            dependencies.append({
                'id': dep_id, 'version': dep_version, 'digest': dep_digest,
            })
        key = (recipe_id, platform['os'], platform['architecture'])
        if key in seen_recipes:
            raise _bad_catalog('recipe id/platform pairs must be unique')
        seen_recipes.add(key)
        recipes.append({
            'id': recipe_id,
            'version': version,
            'base_id': base_id,
            'platform': platform,
            'lock_digest': lock_digest,
            'allowed_sources': sorted(sources_seen),
            'dependencies': sorted(dependencies, key=lambda dep: dep['id']),
        })
    normalized = {
        'schema_version': CATALOG_SCHEMA_VERSION,
        'catalog_version': catalog_version,
        'bases': [bases[base_id] for base_id in sorted(bases)],
        'recipes': sorted(recipes, key=lambda item: (
            item['id'], item['platform']['os'],
            item['platform']['architecture'])),
    }
    return copy.deepcopy(normalized)


def _read_bounded_file(path, limit):
    """Read a bounded regular non-symlink file; return bytes or ``None``."""
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_size < 0 or info.st_size > limit):
        return None
    try:
        descriptor = os.open(path, os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
    except OSError:
        return None
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode)
                or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)
                or before.st_size < 0 or before.st_size > limit):
            return None
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return None
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if total != before.st_size:
            return None
        for field in ('st_dev', 'st_ino', 'st_mode', 'st_size',
                      'st_mtime_ns', 'st_ctime_ns'):
            if getattr(before, field) != getattr(after, field):
                return None
        return b''.join(chunks)
    except OSError:
        return None
    finally:
        os.close(descriptor)


def load_catalog(path=None):
    """Load and strictly validate the reviewed catalog (bundled by default)."""
    target = DEFAULT_CATALOG_PATH if path is None else Path(path)
    raw = _read_bounded_file(target, MAX_CATALOG_BYTES)
    if raw is None:
        raise _bad_catalog('approved image catalog is unavailable')
    try:
        parsed = _execution_plan._strict_json(raw)
    except Exception:
        raise _bad_catalog('approved image catalog is malformed') from None
    return validate_catalog(parsed)


def catalog_digest(catalog):
    """Canonical digest of a validated catalog document."""
    return _canonical_digest(validate_catalog(catalog))


def _find_base(catalog, base_id):
    if not isinstance(base_id, str) or _IDENTIFIER_RE.fullmatch(base_id) is None:
        raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                         'approved base image is unavailable')
    for base in catalog['bases']:
        if base['id'] == base_id:
            return copy.deepcopy(base)
    raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                     'approved base image is unavailable')


def resolve_recipe(catalog, *, recipe_id, platform=None):
    """Resolve an approved recipe+base for a platform into identity data."""
    normalized = validate_catalog(catalog)
    if not isinstance(recipe_id, str) or _IDENTIFIER_RE.fullmatch(recipe_id) is None:
        raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                         'approved image recipe is unavailable for this platform')
    if platform is not None:
        requested_platform = _normalize_platform(platform)
        if requested_platform is None:
            raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                             'approved image recipe is unavailable for this platform')
    else:
        requested_platform = None
    matches = [
        recipe for recipe in normalized['recipes']
        if recipe['id'] == recipe_id
        and (requested_platform is None or recipe['platform'] == requested_platform)
    ]
    if len(matches) != 1:
        raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                         'approved image recipe is unavailable for this platform')
    recipe = matches[0]
    base = _find_base(normalized, recipe['base_id'])
    keys = derive_keys(
        base_digest=base['digest'], platform=recipe['platform'],
        toolchain=base['toolchain'], lock_digest=recipe['lock_digest'],
        recipe_id=recipe['id'], recipe_version=recipe['version'],
        dependencies=recipe['dependencies'])
    if keys.image_key is None:
        raise ImageError('IMAGE_RECIPE_UNAVAILABLE',
                         'approved image recipe has no usable identity')
    return {
        'recipe_id': recipe['id'],
        'recipe_version': recipe['version'],
        'base_id': base['id'],
        'base_digest': base['digest'],
        'platform': copy.deepcopy(recipe['platform']),
        'toolchain': copy.deepcopy(base['toolchain']),
        'lock_digest': recipe['lock_digest'],
        'allowed_sources': list(recipe['allowed_sources']),
        'dependencies': copy.deepcopy(recipe['dependencies']),
        'image_key': keys.image_key,
    }


# ---------------------------------------------------------------------------
# L2 preparation request model
# ---------------------------------------------------------------------------

def _normalize_requested_names(value, allowed, *, missing_code, label):
    if value is None:
        return list(allowed)
    if (not isinstance(value, (list, tuple))
            or isinstance(value, (str, bytes, bytearray))):
        raise ImageError('IMAGE_PREPARE_INVALID', label + ' must be an array')
    allowed_set = set(allowed)
    seen = set()
    for item in value:
        if not isinstance(item, str):
            raise ImageError('IMAGE_PREPARE_INVALID',
                             label + ' contains an invalid entry')
        if item in seen:
            raise ImageError('IMAGE_PREPARE_INVALID',
                             label + ' contains duplicates')
        if item not in allowed_set:
            raise ImageError(missing_code,
                             label + ' contains an entry not approved by the recipe')
        seen.add(item)
    return sorted(seen)


def build_prepare_request(catalog, *, recipe_id, platform=None, sources=None,
                          dependencies=None):
    """Build a closed, data-only L2 image preparation request.

    Sources are limited to the approved recipe's allowlisted network hosts and
    dependencies to its locked dependency IDs.  Approval is never implied: the
    request records ``approval.status == NOT_REQUESTED`` for L2.
    """
    normalized = validate_catalog(catalog)
    resolved = resolve_recipe(normalized, recipe_id=recipe_id, platform=platform)
    locked_ids = [dep['id'] for dep in resolved['dependencies']]
    selected_sources = _normalize_requested_names(
        sources, resolved['allowed_sources'],
        missing_code='IMAGE_SOURCE_NOT_ALLOWED', label='requested sources')
    selected_dependencies = _normalize_requested_names(
        dependencies, locked_ids,
        missing_code='IMAGE_DEPENDENCY_NOT_ALLOWED',
        label='requested dependencies')
    request = {
        'schema_version': PREPARE_REQUEST_SCHEMA_VERSION,
        'kind': PREPARE_REQUEST_KIND,
        'level': 'L2',
        'recipe_id': resolved['recipe_id'],
        'recipe_version': resolved['recipe_version'],
        'base_id': resolved['base_id'],
        'base_digest': resolved['base_digest'],
        'platform': copy.deepcopy(resolved['platform']),
        'toolchain': copy.deepcopy(resolved['toolchain']),
        'lock_digest': resolved['lock_digest'],
        'image_key': resolved['image_key'],
        'sources': selected_sources,
        'dependencies': selected_dependencies,
        'approval': {
            'required': True, 'status': 'NOT_REQUESTED', 'level': 'L2',
        },
    }
    return validate_prepare_request(request, catalog=normalized)


def _bad_request(message):
    return ImageError('IMAGE_PREPARE_INVALID', message)


def validate_prepare_request(value, *, catalog=None):
    """Validate a closed L2 prepare request; return a fresh copy."""
    if not isinstance(value, Mapping):
        raise _bad_request('prepare request must be an object')
    ok, raw = _safe_copy(value)
    if not ok or set(raw) != _REQUEST_KEYS:
        raise _bad_request('prepare request has missing or unknown fields')
    if type(raw['schema_version']) is not int or raw['schema_version'] != PREPARE_REQUEST_SCHEMA_VERSION:
        raise _bad_request('unsupported prepare request schema_version')
    if raw['kind'] != PREPARE_REQUEST_KIND:
        raise _bad_request('prepare request kind is invalid')
    if raw['level'] != 'L2':
        raise _bad_request('image preparation is an L2 action')
    recipe_id = raw['recipe_id']
    if (not isinstance(recipe_id, str)
            or _IDENTIFIER_RE.fullmatch(recipe_id) is None
            or not _valid_metadata_value(recipe_id)):
        raise _bad_request('prepare request recipe_id is invalid')
    version_ok, recipe_version = _normalize_recipe_version(raw['recipe_version'])
    if not version_ok:
        raise _bad_request('prepare request recipe_version is invalid')
    base_id = raw['base_id']
    if (not isinstance(base_id, str)
            or _IDENTIFIER_RE.fullmatch(base_id) is None
            or not _valid_metadata_value(base_id)):
        raise _bad_request('prepare request base_id is invalid')
    for field in ('base_digest', 'lock_digest', 'image_key'):
        if not _is_digest(raw[field]):
            raise _bad_request('prepare request ' + field + ' is invalid')
    platform = _normalize_platform(raw['platform'])
    if platform is None:
        raise _bad_request('prepare request platform is not supported')
    toolchain_ok, toolchain = _normalize_toolchain(raw['toolchain'])
    if not toolchain_ok or not isinstance(toolchain, dict):
        raise _bad_request('prepare request toolchain is invalid')
    sources = raw['sources']
    dependencies = raw['dependencies']
    if not isinstance(sources, list) or not isinstance(dependencies, list):
        raise _bad_request('prepare request scope must be arrays')
    seen_sources = set()
    for source in sources:
        if not isinstance(source, str) or _NETWORK_RE.fullmatch(source) is None:
            raise _bad_request('prepare request sources contain an invalid entry')
        if source in seen_sources:
            raise _bad_request('prepare request sources must be unique')
        seen_sources.add(source)
    if sources != sorted(seen_sources):
        raise _bad_request('prepare request sources are not canonical')
    seen_deps = set()
    for dependency in dependencies:
        if (not isinstance(dependency, str)
                or _IDENTIFIER_RE.fullmatch(dependency) is None):
            raise _bad_request('prepare request dependencies contain an invalid entry')
        if dependency in seen_deps:
            raise _bad_request('prepare request dependencies must be unique')
        seen_deps.add(dependency)
    if dependencies != sorted(seen_deps):
        raise _bad_request('prepare request dependencies are not canonical')
    approval = raw['approval']
    if (not isinstance(approval, dict) or set(approval) != _APPROVAL_KEYS
            or approval.get('required') is not True
            or approval.get('status') != 'NOT_REQUESTED'
            or approval.get('level') != 'L2'):
        raise _bad_request('prepare request approval state is invalid')
    normalized = {
        'schema_version': PREPARE_REQUEST_SCHEMA_VERSION,
        'kind': PREPARE_REQUEST_KIND,
        'level': 'L2',
        'recipe_id': recipe_id,
        'recipe_version': recipe_version,
        'base_id': base_id,
        'base_digest': raw['base_digest'],
        'platform': platform,
        'toolchain': toolchain,
        'lock_digest': raw['lock_digest'],
        'image_key': raw['image_key'],
        'sources': list(sources),
        'dependencies': list(dependencies),
        'approval': {'required': True, 'status': 'NOT_REQUESTED', 'level': 'L2'},
    }
    if catalog is not None:
        normalized_catalog = validate_catalog(catalog)
        resolved = resolve_recipe(
            normalized_catalog, recipe_id=recipe_id, platform=platform)
        for field in ('recipe_version', 'base_id', 'base_digest', 'platform',
                      'toolchain', 'lock_digest', 'image_key'):
            if normalized[field] != resolved[field]:
                raise ImageError(
                    'IMAGE_REQUEST_STALE',
                    'prepare request does not match the approved recipe catalog')
        if not set(sources) <= set(resolved['allowed_sources']):
            raise ImageError('IMAGE_SOURCE_NOT_ALLOWED',
                             'requested sources are not approved by the recipe')
        locked_ids = {dep['id'] for dep in resolved['dependencies']}
        if not set(dependencies) <= locked_ids:
            raise ImageError('IMAGE_DEPENDENCY_NOT_ALLOWED',
                             'requested dependencies are not in the approved lock')
    return copy.deepcopy(normalized)


def prepare_request_digest(request, *, catalog=None):
    """Canonical SHA-256 digest of a validated prepare request."""
    return _canonical_digest(validate_prepare_request(request, catalog=catalog))


# ---------------------------------------------------------------------------
# Trusted local image store and offline preparation model
# ---------------------------------------------------------------------------

class ImageBackendError(ValueError):
    """Stable failure raised by an injected trusted preparation backend."""

    def __init__(self, code: str, message: str):
        if (code not in BACKEND_FAILURE_CODES
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ImageBackendError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _same_file_stat(before, after):
    return all(getattr(before, field) == getattr(after, field)
               for field in ('st_dev', 'st_ino', 'st_mode', 'st_size',
                             'st_mtime_ns', 'st_ctime_ns'))


def _fsync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | _DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _base_record(base):
    body = {
        'schema_version': IMAGE_RECORD_VERSION,
        'kind': IMAGE_RECORD_KIND,
        'role': 'base',
        'base_id': base['id'],
        'base_digest': base['digest'],
        'digest': base['digest'],
        'platform': copy.deepcopy(base['platform']),
        'toolchain': copy.deepcopy(base['toolchain']),
        'lock_digest': base['lock_digest'],
        'recipe_version': base['recipe_version'],
        'layers': [{
            'kind': 'base', 'base_id': base['id'], 'digest': base['digest'],
        }],
    }
    body['record_digest'] = _canonical_digest(body)
    return body


def _extension_digest(image_key, base_digest, layer_digest):
    return _canonical_digest({
        'kind': 'rtc-simulated-extension-image',
        'version': 1,
        'image_key': image_key,
        'base_digest': base_digest,
        'layer_digest': layer_digest,
    })


def _extension_record(request, resolved, layer_digest):
    final_digest = _extension_digest(
        request['image_key'], resolved['base_digest'], layer_digest)
    body = {
        'schema_version': IMAGE_RECORD_VERSION,
        'kind': IMAGE_RECORD_KIND,
        'role': 'extension',
        'recipe_id': resolved['recipe_id'],
        'recipe_version': resolved['recipe_version'],
        'base_id': resolved['base_id'],
        'base_digest': resolved['base_digest'],
        'image_key': request['image_key'],
        'digest': final_digest,
        'platform': copy.deepcopy(resolved['platform']),
        'toolchain': copy.deepcopy(resolved['toolchain']),
        'lock_digest': resolved['lock_digest'],
        'dependencies': copy.deepcopy(resolved['dependencies']),
        'layers': [
            {
                'kind': 'base', 'base_id': resolved['base_id'],
                'digest': resolved['base_digest'],
            },
            {
                'kind': 'extension',
                'digest': layer_digest,
                'recipe_id': resolved['recipe_id'],
                'recipe_version': resolved['recipe_version'],
                'dependencies': list(request['dependencies']),
                'sources': list(request['sources']),
            },
        ],
    }
    body['record_digest'] = _canonical_digest(body)
    return body


def _normalize_record_list(value, pattern):
    if not isinstance(value, list):
        return None
    seen = set()
    for item in value:
        if not isinstance(item, str) or pattern.fullmatch(item) is None:
            return None
        if item in seen:
            return None
        seen.add(item)
    if value != sorted(seen):
        return None
    return list(value)


def _validate_record(value, expected_hex, directory):
    """Validate one local record and its layer blob; return copy or ``None``."""
    ok, record = _safe_copy(value)
    if not ok or not isinstance(record, dict):
        return None
    if _HEX64_RE.fullmatch(expected_hex) is None:
        return None
    if (type(record.get('schema_version')) is not int
            or record.get('schema_version') != IMAGE_RECORD_VERSION
            or record.get('kind') != IMAGE_RECORD_KIND):
        return None
    role = record.get('role')
    expected_keys = (_BASE_RECORD_KEYS if role == 'base'
                     else _EXTENSION_RECORD_KEYS if role == 'extension' else None)
    if expected_keys is None or set(record) != expected_keys:
        return None
    record_digest = record.get('record_digest')
    if not _is_digest(record_digest):
        return None
    body = dict(record)
    del body['record_digest']
    if _canonical_digest(body) != record_digest:
        return None
    digest = record.get('digest')
    if not _is_digest(digest) or digest[7:] != expected_hex:
        return None
    base_digest = record.get('base_digest')
    base_id = record.get('base_id')
    platform = _normalize_platform(record.get('platform'))
    toolchain_ok, toolchain = _normalize_toolchain(record.get('toolchain'))
    lock_digest = record.get('lock_digest')
    version_ok, recipe_version = _normalize_recipe_version(record.get('recipe_version'))
    if (not _is_digest(base_digest)
            or not isinstance(base_id, str)
            or _IDENTIFIER_RE.fullmatch(base_id) is None
            or platform is None or not toolchain_ok
            or not isinstance(toolchain, dict)
            or not _is_digest(lock_digest) or not version_ok):
        return None
    layers = record.get('layers')
    if role == 'base':
        if digest != base_digest:
            return None
        if (not isinstance(layers, list) or len(layers) != 1
                or not isinstance(layers[0], dict)
                or set(layers[0]) != _BASE_LAYER_KEYS
                or layers[0].get('kind') != 'base'
                or layers[0].get('base_id') != base_id
                or layers[0].get('digest') != base_digest):
            return None
        return copy.deepcopy(record)
    recipe_id = record.get('recipe_id')
    image_key = record.get('image_key')
    if (not isinstance(recipe_id, str)
            or _IDENTIFIER_RE.fullmatch(recipe_id) is None
            or not _is_digest(image_key)):
        return None
    raw_pins = record.get('dependencies')
    pins_ok, normalized_pins = _normalize_dependency_pins(raw_pins)
    if (not pins_ok or not isinstance(raw_pins, list) or not normalized_pins
            or normalized_pins != raw_pins):
        return None
    keys = derive_keys(
        base_digest=base_digest, platform=platform, toolchain=toolchain,
        lock_digest=lock_digest, recipe_id=recipe_id,
        recipe_version=recipe_version, dependencies=normalized_pins)
    if keys.image_key != image_key:
        return None
    if not isinstance(layers, list) or len(layers) != 2:
        return None
    base_layer, extension_layer = layers
    if (not isinstance(base_layer, dict) or set(base_layer) != _BASE_LAYER_KEYS
            or base_layer.get('kind') != 'base'
            or base_layer.get('base_id') != base_id
            or base_layer.get('digest') != base_digest):
        return None
    if (not isinstance(extension_layer, dict)
            or set(extension_layer) != _EXTENSION_LAYER_KEYS
            or extension_layer.get('kind') != 'extension'):
        return None
    layer_digest = extension_layer.get('digest')
    if not _is_digest(layer_digest):
        return None
    if (extension_layer.get('recipe_id') != recipe_id
            or extension_layer.get('recipe_version') != recipe_version):
        return None
    requested_dependencies = _normalize_record_list(
        extension_layer.get('dependencies'), _IDENTIFIER_RE)
    if (requested_dependencies is None
            or _normalize_record_list(extension_layer.get('sources'),
                                      _NETWORK_RE) is None):
        return None
    if not set(requested_dependencies) <= {
            pin['id'] for pin in normalized_pins}:
        return None
    blob_path = (Path(directory) / 'layers'
                 / (layer_digest[7:] + '.layer'))
    layer_bytes = _read_bounded_file(blob_path, MAX_LAYER_BYTES)
    if layer_bytes is None or not layer_bytes:
        return None
    if 'sha256:' + hashlib.sha256(layer_bytes).hexdigest() != layer_digest:
        return None
    if _extension_digest(image_key, base_digest, layer_digest) != digest:
        return None
    return copy.deepcopy(record)


class LocalImageStore:
    """Controller-owned local image store (no pulls, no daemon, no network).

    Layout below ``root``::

        images/<digest-hex>/record.json
        images/<digest-hex>/layers/<layer-digest-hex>.layer   # extension

    Lookup verifies every local record's canonical ``record_digest``, identity
    fields, simulated final digest and extension layer bytes.  Any corrupt or
    unexpected entry makes lookups fail closed with ``CACHE_CORRUPT`` and a
    ``None`` digest.  Records are installed atomically from a private staging
    directory; an existing target is never overwritten.
    """

    def __init__(self, root):
        try:
            self.root = Path(root)
        except TypeError:
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store path is invalid') from None
        self.images_dir = self.root / 'images'

    def _ensure_images_dir(self):
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = os.lstat(self.root)
        except OSError:
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store is unavailable') from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store is unavailable')
        try:
            self.images_dir.mkdir(mode=0o700, exist_ok=True)
            images_info = os.lstat(self.images_dir)
        except OSError:
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store is unavailable') from None
        if stat.S_ISLNK(images_info.st_mode) or not stat.S_ISDIR(images_info.st_mode):
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store is unavailable')
        return self.images_dir

    def _scan_records(self):
        try:
            info = os.lstat(self.images_dir)
        except FileNotFoundError:
            return [], None
        except OSError:
            return [], 'IMAGE_CACHE_CORRUPT'
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return [], 'IMAGE_CACHE_CORRUPT'
        try:
            names = sorted(os.listdir(self.images_dir))
        except OSError:
            return [], 'IMAGE_CACHE_CORRUPT'
        records = []
        corrupt = False
        for name in names:
            if name.startswith('.tmp-'):
                continue
            if _HEX64_RE.fullmatch(name) is None:
                corrupt = True
                continue
            directory = self.images_dir / name
            try:
                directory_info = os.lstat(directory)
            except OSError:
                corrupt = True
                continue
            if (stat.S_ISLNK(directory_info.st_mode)
                    or not stat.S_ISDIR(directory_info.st_mode)):
                corrupt = True
                continue
            raw = _read_bounded_file(directory / 'record.json', MAX_RECORD_BYTES)
            if raw is None:
                corrupt = True
                continue
            try:
                parsed = _execution_plan._strict_json(raw)
            except Exception:
                corrupt = True
                continue
            record = _validate_record(parsed, name, directory)
            if record is None:
                corrupt = True
                continue
            records.append(record)
        return records, ('IMAGE_CACHE_CORRUPT' if corrupt else None)

    def _lookup_extension_key(self, image_key):
        if not _is_digest(image_key):
            return {
                'status': 'UNAVAILABLE', 'role': 'extension', 'digest': None,
                'image_key': None, 'record': None,
                'reason': 'IMAGE_IDENTITY_UNKNOWN',
            }
        records, corrupt = self._scan_records()
        if corrupt:
            return {
                'status': 'CACHE_CORRUPT', 'role': 'extension', 'digest': None,
                'image_key': image_key, 'record': None, 'reason': corrupt,
            }
        matches = sorted(
            (record for record in records
             if record['role'] == 'extension'
             and record['image_key'] == image_key),
            key=lambda item: item['digest'])
        if not matches:
            return {
                'status': 'UNAVAILABLE', 'role': 'extension', 'digest': None,
                'image_key': image_key, 'record': None,
                'reason': 'IMAGE_NOT_PRESENT',
            }
        record = matches[0]
        return {
            'status': 'AVAILABLE', 'role': 'extension',
            'digest': record['digest'], 'image_key': image_key,
            'record': copy.deepcopy(record), 'reason': None,
        }

    def lookup(self, *, base_digest=None, platform=None, toolchain=None,
               lock_digest=None, recipe_version=None, recipe_id=None,
               dependencies=None):
        """Look up a prepared extension image by its image identity fields.

        Callers must pass the complete approved dependency pin set as
        ``dependencies`` (the same pins used to build the record); omitting
        them looks up a legacy no-pin identity and never reuses a pinned image.
        """
        keys = derive_keys(
            base_digest=base_digest, platform=platform, toolchain=toolchain,
            lock_digest=lock_digest, recipe_version=recipe_version,
            recipe_id=recipe_id, dependencies=dependencies)
        if keys.image_key is None:
            return {
                'status': 'UNAVAILABLE', 'role': 'extension', 'digest': None,
                'image_key': None, 'record': None,
                'reason': keys.unavailable[0] if keys.unavailable
                else 'IMAGE_IDENTITY_UNKNOWN',
            }
        return self._lookup_extension_key(keys.image_key)

    def lookup_recipe(self, catalog, *, recipe_id, platform=None):
        """Trusted local lookup for an approved recipe/platform."""
        resolved = resolve_recipe(catalog, recipe_id=recipe_id,
                                  platform=platform)
        return self._lookup_extension_key(resolved['image_key'])

    def lookup_base(self, catalog, base_id):
        """Verify that a catalog-pinned base image exists in the local store."""
        normalized = validate_catalog(catalog)
        base = _find_base(normalized, base_id)
        result = {
            'status': 'UNAVAILABLE', 'role': 'base', 'digest': None,
            'image_key': None, 'record': None,
            'reason': 'BASE_IMAGE_UNAVAILABLE',
        }
        records, corrupt = self._scan_records()
        if corrupt:
            result.update(status='CACHE_CORRUPT', reason=corrupt)
            return result
        for record in records:
            if record['role'] != 'base' or record['base_id'] != base['id']:
                continue
            if (record['digest'] == base['digest']
                    and record['platform'] == base['platform']
                    and record['toolchain'] == base['toolchain']
                    and record['lock_digest'] == base['lock_digest']
                    and record['recipe_version'] == base['recipe_version']):
                result.update(status='AVAILABLE', digest=record['digest'],
                              record=copy.deepcopy(record), reason=None)
                return result
        return result

    def _publish(self, record, hexname, *, layer_bytes=None, layer_digest=None):
        images_dir = self._ensure_images_dir()
        target = images_dir / hexname
        if os.path.lexists(target):
            raise ImageError('IMAGE_STORE_CONFLICT',
                             'existing local image differs or is corrupt')
        try:
            staging = Path(tempfile.mkdtemp(prefix='.tmp-', dir=str(images_dir)))
        except OSError:
            raise ImageError('IMAGE_STORE_INVALID',
                             'local image store is unavailable') from None
        published = False
        staging_info = None
        try:
            try:
                payload = (json.dumps(record, ensure_ascii=False, allow_nan=False,
                                      sort_keys=True, indent=2) + '\n').encode('utf-8')
                record_path = staging / 'record.json'
                with open(record_path, 'xb') as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(record_path, 0o600)
                if layer_bytes is not None:
                    layers = staging / 'layers'
                    layers.mkdir(mode=0o700)
                    blob = layers / (layer_digest[7:] + '.layer')
                    with open(blob, 'xb') as handle:
                        handle.write(layer_bytes)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(blob, 0o600)
                _fsync_directory(staging)
                if os.path.lexists(target):
                    raise ImageError('IMAGE_STORE_CONFLICT',
                                     'existing local image differs or is corrupt')
                try:
                    staging_info = os.lstat(staging)
                except OSError:
                    raise ImageError('IMAGE_STORE_WRITE_FAILED',
                                     'local image store cannot be written') from None
                try:
                    os.rename(staging, target)
                except OSError:
                    raise ImageError('IMAGE_STORE_CONFLICT',
                                     'existing local image differs or is corrupt') from None
                published = True
                _fsync_directory(images_dir)
            except ImageError:
                raise
            except OSError:
                raise ImageError('IMAGE_STORE_WRITE_FAILED',
                                 'local image store cannot be written') from None
        except BaseException:
            if published:
                self._remove_published_if_same(target, staging_info)
            else:
                shutil.rmtree(staging, ignore_errors=True)
            raise

    @staticmethod
    def _remove_published_if_same(target, expected_info):
        """Best-effort rollback of a target this call just renamed into place."""
        if expected_info is None:
            return
        try:
            current = os.lstat(target)
        except OSError:
            return
        if (not stat.S_ISDIR(current.st_mode)
                or (current.st_dev, current.st_ino)
                != (expected_info.st_dev, expected_info.st_ino)):
            return
        shutil.rmtree(target, ignore_errors=True)

    def install_base(self, catalog, base_id):
        """Install one catalog-pinned base fixture into the trusted store.

        This is an explicit controller-side offline fixture install, not a
        pull: no daemon/network is contacted.  Existing paths are never
        overwritten; an identical verified record is an idempotent no-op.
        """
        normalized = validate_catalog(catalog)
        base = _find_base(normalized, base_id)
        record = _base_record(base)
        hexname = record['digest'][7:]
        target = self.images_dir / hexname
        if os.path.lexists(target):
            raw = _read_bounded_file(target / 'record.json', MAX_RECORD_BYTES)
            existing = None
            if raw is not None:
                try:
                    parsed = _execution_plan._strict_json(raw)
                    existing = _validate_record(parsed, hexname, target)
                except Exception:
                    existing = None
            if existing != record:
                raise ImageError('IMAGE_STORE_CONFLICT',
                                 'existing local image differs or is corrupt')
            return {
                'created': False, 'digest': record['digest'],
                'base_id': base['id'], 'record': copy.deepcopy(existing),
            }
        self._publish(record, hexname)
        return {
            'created': True, 'digest': record['digest'], 'base_id': base['id'],
            'record': copy.deepcopy(record),
        }

    def _install_extension(self, record, layer_bytes):
        hexname = record['digest'][7:]
        target = self.images_dir / hexname
        if os.path.lexists(target):
            raw = _read_bounded_file(target / 'record.json', MAX_RECORD_BYTES)
            existing = None
            if raw is not None:
                try:
                    parsed = _execution_plan._strict_json(raw)
                    existing = _validate_record(parsed, hexname, target)
                except Exception:
                    existing = None
            if existing != record:
                raise ImageError('IMAGE_STORE_CONFLICT',
                                 'existing local image differs or is corrupt')
            return False
        self._publish(record, hexname, layer_bytes=layer_bytes,
                      layer_digest=record['layers'][1]['digest'])
        return True


def lookup_local(store, catalog, *, recipe_id, platform=None):
    """Module-level trusted local lookup (accepts a store or a store path)."""
    if not isinstance(store, LocalImageStore):
        store = LocalImageStore(store)
    return store.lookup_recipe(catalog, recipe_id=recipe_id, platform=platform)


def _prepare_result(status, *, image_key, digest=None, record=None, built=False,
                    cache_written=False, reason=None):
    return {
        'status': status,
        'digest': digest,
        'image_key': image_key,
        'built': built,
        'cache_written': cache_written,
        'record': record,
        'reason': reason,
    }


def prepare_image(request, *, catalog=None, store, builder=None,
                  max_layer_bytes=MAX_LAYER_BYTES):
    """Offline L2 preparation model for one base + extension image.

    ``builder`` is an injected trusted controller-side backend implementing
    ``build_extension(*, request, recipe, base) -> bytes``; this module ships
    no real Docker/network builder.  Without one the result is
    ``BACKEND_UNAVAILABLE``.  A verified local extension image is reused
    without invoking the builder.  Every failure leaves the local store
    byte-for-byte untouched and reports ``digest: None`` (never a guessed
    digest).  Backend failures are mapped to ``EGRESS_DENIED``,
    ``BUILD_FAILED`` or ``BACKEND_UNAVAILABLE``.
    """
    if catalog is None:
        catalog = load_catalog()
    normalized_catalog = validate_catalog(catalog)
    if not isinstance(store, LocalImageStore):
        raise ImageError('IMAGE_STORE_INVALID', 'local image store is invalid')
    if type(max_layer_bytes) is not int or max_layer_bytes < 1:
        raise _bad_request('layer byte limit is invalid')
    normalized_request = validate_prepare_request(
        request, catalog=normalized_catalog)
    resolved = resolve_recipe(
        normalized_catalog, recipe_id=normalized_request['recipe_id'],
        platform=normalized_request['platform'])
    key = normalized_request['image_key']
    existing = store._lookup_extension_key(key)
    if existing['status'] == 'AVAILABLE':
        return _prepare_result(
            'REUSED', image_key=key, digest=existing['digest'],
            record=existing['record'])
    if existing['status'] == 'CACHE_CORRUPT':
        return _prepare_result(
            'CACHE_CORRUPT', image_key=key,
            reason=existing['reason'] or 'IMAGE_CACHE_CORRUPT')
    base_lookup = store.lookup_base(normalized_catalog, resolved['base_id'])
    if base_lookup['status'] == 'CACHE_CORRUPT':
        return _prepare_result('CACHE_CORRUPT', image_key=key,
                               reason=base_lookup['reason'])
    if (base_lookup['status'] != 'AVAILABLE'
            or base_lookup['digest'] != resolved['base_digest']):
        return _prepare_result('BASE_UNAVAILABLE', image_key=key,
                               reason='BASE_IMAGE_UNAVAILABLE')
    if builder is None:
        return _prepare_result('BACKEND_UNAVAILABLE', image_key=key,
                               reason='NO_APPROVED_PREPARE_BACKEND')
    try:
        layer = builder.build_extension(
            request=copy.deepcopy(normalized_request),
            recipe=copy.deepcopy(resolved),
            base=copy.deepcopy(base_lookup['record']))
    except ImageBackendError as exc:
        status = exc.code if exc.code in BACKEND_FAILURE_CODES else 'BUILD_FAILED'
        return _prepare_result(status, image_key=key, reason=exc.code)
    except Exception:
        return _prepare_result('BUILD_FAILED', image_key=key,
                               reason='BACKEND_FAILED')
    if isinstance(layer, bytearray):
        layer = bytes(layer)
    if (not isinstance(layer, bytes) or not layer
            or len(layer) > max_layer_bytes):
        return _prepare_result('BUILD_FAILED', image_key=key,
                               reason='INVALID_LAYER_OUTPUT')
    layer_digest = 'sha256:' + hashlib.sha256(layer).hexdigest()
    record = _extension_record(normalized_request, resolved, layer_digest)
    try:
        store._install_extension(record, layer)
    except ImageError as exc:
        status = ('CACHE_CORRUPT' if exc.code == 'IMAGE_STORE_CONFLICT'
                  else 'CACHE_WRITE_FAILED')
        return _prepare_result(status, image_key=key, reason=exc.code)
    except Exception:
        return _prepare_result('CACHE_WRITE_FAILED', image_key=key,
                               reason='IMAGE_STORE_WRITE_FAILED')
    verified = store._lookup_extension_key(key)
    if (verified['status'] != 'AVAILABLE'
            or verified['digest'] != record['digest']):
        return _prepare_result('CACHE_CORRUPT', image_key=key,
                               reason=verified['reason'] or 'IMAGE_VERIFY_FAILED')
    return _prepare_result(
        'PREPARED', image_key=key, digest=verified['digest'],
        record=verified['record'], built=True, cache_written=True)

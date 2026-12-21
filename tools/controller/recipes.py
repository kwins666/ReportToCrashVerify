"""Controller-owned fixed build/test recipes for approved projects (v0.3 Task 6).

A recipe is trusted controller configuration, never project data.  It names a
closed set of approved test IDs and project-relative paths and carries fixed
argv tuples for configure/build and for each approved CTest invocation.  Raw
strings, project CI snippets, report text and Agent-supplied arguments are
never accepted or concatenated into a command.  The only dynamic selection is
a subset of IDs already approved both by the recipe and by the trusted Task-1
test catalog; commands come from the fixed per-test table.

No method in this module starts a process, container, network request or host
build.  The bundled recipe is a data-only contract for the harmless pilot
project ``rtc_synthetic_example`` (``synthetic_example_test``).  Real Docker
and real CMake/CTest execution are NOT_RUN by the offline suite.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

import execution_plan as _execution_plan

RECIPE_SCHEMA_VERSION = 1
ADAPTER_CMAKE_CTEST = 'cmake-ctest-v1'
BUILTIN_RECIPE_ID = 'ctest-approved-v1'
BUILTIN_PROJECT_NAME = 'rtc_synthetic_example'
BUILTIN_TEST_ID = 'synthetic_example_test'
BUILTIN_TEST_PATH = 'tests/example_test.cpp'

_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]{0,127}\Z')
_IDENTIFIER_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
_PROJECT_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_PLATFORMS = (('linux', 'amd64'), ('linux', 'arm64'))
_SHELL_MARKERS = ('\x00', '\n', '\r', '\t', ' ', ';', '&', '|', '`', '$(',
                  '<', '>', "'", '"', '\\')
_MAX_TOKEN_LENGTH = 256


class RecipeError(ValueError):
    """Stable recipe validation/unavailability error with a short message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str) or _CODE_RE.fullmatch(code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid RecipeError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _valid_test_id(value):
    return isinstance(value, str) and _IDENTIFIER_RE.fullmatch(value) is not None


def _valid_project_path(value):
    if (not isinstance(value, str) or not value or value != value.strip()
            or len(value) > 4096 or value.startswith('/') or '\\' in value
            or any(ord(char) < 0x20 or ord(char) == 0x7f for char in value)):
        return False
    parts = value.split('/')
    return all(part not in ('', '.', '..') for part in parts)


def validate_argv(command):
    """Validate and return one fixed argv tuple; raw strings are rejected."""
    if type(command) is not tuple or not command:
        raise RecipeError('INVALID_RECIPE_COMMAND',
                          'recipe command must be a non-empty argument tuple')
    for token in command:
        if (not isinstance(token, str) or not token
                or len(token) > _MAX_TOKEN_LENGTH
                or any(marker in token for marker in _SHELL_MARKERS)):
            raise RecipeError('INVALID_RECIPE_COMMAND',
                              'recipe command tokens must be fixed argv atoms')
    return command


def _validate_steps(steps, label):
    if type(steps) is not tuple or not steps:
        raise RecipeError('INVALID_RECIPE_COMMAND',
                          label + ' steps must be a non-empty tuple')
    for step in steps:
        validate_argv(step)
    return steps


def _json_safe_copy(value):
    try:
        return _execution_plan._json_safe_copy(value)
    except Exception:
        raise RecipeError('INVALID_RECIPE',
                          'recipe metadata is not JSON-safe') from None


def _validate_metadata(value, label, *, allow_empty=False):
    if isinstance(value, Mapping):
        if not value and not allow_empty:
            raise RecipeError('INVALID_RECIPE', label + ' must not be empty')
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise RecipeError('INVALID_RECIPE', label + ' key is invalid')
            _validate_metadata(item, label)
        return
    if type(value) is tuple:
        if not value and not allow_empty:
            raise RecipeError('INVALID_RECIPE', label + ' must not be empty')
        for item in value:
            _validate_metadata(item, label)
        return
    if (value is None or isinstance(value, (str, int, float))
            and not isinstance(value, bool)):
        return
    if isinstance(value, bool):
        return
    raise RecipeError('INVALID_RECIPE', label + ' has an unsupported value')


@dataclass(frozen=True)
class RecipeTest:
    """One fixed, catalog-authorized project test and its CTest argv."""

    test_id: str
    path: str
    ctest_name: str
    test_steps: tuple

    def __post_init__(self):
        if not _valid_test_id(self.test_id):
            raise RecipeError('INVALID_RECIPE', 'recipe test id is invalid')
        if not _valid_project_path(self.path):
            raise RecipeError('INVALID_RECIPE', 'recipe test path is invalid')
        if not _valid_test_id(self.ctest_name):
            raise RecipeError('INVALID_RECIPE', 'recipe ctest name is invalid')
        _validate_steps(self.test_steps, 'test')


@dataclass(frozen=True)
class Recipe:
    """Immutable controller-owned recipe; commands are always fixed tuples."""

    recipe_id: str
    version: int
    project_name: str
    adapter: str
    platforms: tuple
    profiles: tuple
    tests: tuple
    build_config: Mapping
    detectors: tuple
    environment: Mapping
    collectors: tuple
    build_steps: tuple
    schema_version: int = RECIPE_SCHEMA_VERSION

    def __post_init__(self):
        if type(self.schema_version) is not int or self.schema_version != RECIPE_SCHEMA_VERSION:
            raise RecipeError('INVALID_RECIPE', 'unsupported recipe schema_version')
        if type(self.version) is not int or self.version < 1:
            raise RecipeError('INVALID_RECIPE', 'recipe version must be a positive integer')
        if (not isinstance(self.recipe_id, str)
                or _IDENTIFIER_RE.fullmatch(self.recipe_id) is None):
            raise RecipeError('INVALID_RECIPE', 'recipe id is invalid')
        if (not isinstance(self.project_name, str)
                or _PROJECT_NAME_RE.fullmatch(self.project_name) is None):
            raise RecipeError('INVALID_RECIPE', 'recipe project name is invalid')
        if self.adapter != ADAPTER_CMAKE_CTEST:
            raise RecipeError('INVALID_RECIPE', 'unsupported recipe adapter')
        if (type(self.platforms) is not tuple or not self.platforms
                or any(type(item) is not tuple or len(item) != 2
                       or item not in _PLATFORMS for item in self.platforms)):
            raise RecipeError('INVALID_RECIPE', 'recipe platforms are invalid')
        if (type(self.profiles) is not tuple or not self.profiles
                or any(item not in _execution_plan.PROFILE_NAMES
                       for item in self.profiles)
                or len(set(self.profiles)) != len(self.profiles)):
            raise RecipeError('INVALID_RECIPE', 'recipe profiles are invalid')
        if (type(self.tests) is not tuple or not self.tests
                or any(type(item) is not RecipeTest for item in self.tests)):
            raise RecipeError('INVALID_RECIPE', 'recipe tests are invalid')
        ids = [item.test_id for item in self.tests]
        paths = [item.path for item in self.tests]
        if len(set(ids)) != len(ids) or len(set(paths)) != len(paths):
            raise RecipeError('INVALID_RECIPE', 'recipe tests must be unique')
        object.__setattr__(self, 'tests', tuple(sorted(
            self.tests, key=lambda item: item.test_id)))
        _validate_steps(self.build_steps, 'build')
        if not isinstance(self.build_config, Mapping):
            raise RecipeError('INVALID_RECIPE', 'recipe build_config must be a mapping')
        _json_safe_copy(dict(self.build_config))
        _validate_metadata(self.build_config, 'build_config')
        _validate_metadata(self.detectors, 'detectors', allow_empty=True)
        if not isinstance(self.environment, Mapping):
            raise RecipeError('INVALID_RECIPE', 'recipe environment must be a mapping')
        _validate_metadata(self.environment, 'environment')
        _validate_metadata(self.collectors, 'collectors', allow_empty=True)

    @property
    def test_ids(self):
        return tuple(item.test_id for item in self.tests)

    @property
    def test_paths(self):
        return {item.test_id: item.path for item in self.tests}

    def _selected(self, test_ids):
        if (not isinstance(test_ids, (list, tuple))
                or isinstance(test_ids, (str, bytes, bytearray))):
            raise RecipeError('INVALID_TEST_SELECTION',
                              'test_ids must be a non-empty approved identifier list')
        if not test_ids:
            raise RecipeError('INVALID_TEST_SELECTION',
                              'test_ids must not be empty')
        known = {item.test_id: item for item in self.tests}
        seen = set()
        for test_id in test_ids:
            if not _valid_test_id(test_id) or test_id not in known:
                raise RecipeError('TEST_NOT_APPROVED',
                                  'test id is not approved by the fixed recipe')
            if test_id in seen:
                raise RecipeError('INVALID_TEST_SELECTION',
                                  'test_ids must not contain duplicates')
            seen.add(test_id)
        return [known[test_id] for test_id in sorted(seen)]

    def commands_for(self, phase, test_ids=None):
        """Return fixed argv steps for ``build`` or ``test`` only."""
        if phase == 'build':
            if test_ids is not None:
                self._selected(test_ids)
            return tuple(self.build_steps)
        if phase == 'test':
            selected = self._selected(test_ids)
            steps = []
            for entry in selected:
                steps.extend(entry.test_steps)
            return tuple(steps)
        raise RecipeError('UNSUPPORTED_PHASE', 'unsupported recipe phase')

    def cache_context(self):
        """Return plain JSON-safe cache metadata (never commands from input)."""
        return {
            'build_config': _plain(self.build_config),
            'detectors': _plain(self.detectors),
            'environment': _plain(self.environment),
            'collectors': _plain(self.collectors),
        }

    def commands_digest(self):
        """Return a canonical digest binding recipe version and fixed argv.

        The digest covers everything that determines what actually runs in
        the isolated containers: the adapter, version, configure/build steps
        and every per-test CTest step.  Cache identities include it so that
        changing either version or a command invalidates old build/test keys.
        """
        body = {
            'schema_version': self.schema_version,
            'recipe_id': self.recipe_id,
            'version': self.version,
            'adapter': self.adapter,
            'build_steps': [list(step) for step in self.build_steps],
            'tests': [{
                'id': item.test_id,
                'ctest_name': item.ctest_name,
                'test_steps': [list(step) for step in item.test_steps],
            } for item in self.tests],
        }
        return hashlib.sha256(
            _execution_plan._canonical_bytes(body)).hexdigest()

    def as_dict(self):
        return {
            'schema_version': self.schema_version,
            'recipe_id': self.recipe_id,
            'version': self.version,
            'project_name': self.project_name,
            'adapter': self.adapter,
            'platforms': [list(item) for item in self.platforms],
            'profiles': list(self.profiles),
            'tests': [{
                'id': item.test_id,
                'path': item.path,
                'ctest_name': item.ctest_name,
                'test_steps': [list(step) for step in item.test_steps],
            } for item in self.tests],
            'build_config': _plain(self.build_config),
            'detectors': _plain(self.detectors),
            'environment': _plain(self.environment),
            'collectors': _plain(self.collectors),
            'build_steps': [list(step) for step in self.build_steps],
        }


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return copy.deepcopy(value)


def _builtin_recipe():
    return Recipe(
        recipe_id=BUILTIN_RECIPE_ID,
        version=1,
        project_name=BUILTIN_PROJECT_NAME,
        adapter=ADAPTER_CMAKE_CTEST,
        platforms=(('linux', 'amd64'), ('linux', 'arm64')),
        profiles=tuple(_execution_plan.PROFILE_NAMES),
        tests=(
            RecipeTest(
                test_id=BUILTIN_TEST_ID,
                path=BUILTIN_TEST_PATH,
                ctest_name=BUILTIN_TEST_ID,
                test_steps=(
                    ('ctest', '--test-dir', '/work/build',
                     '--output-on-failure', '-R',
                     '^' + BUILTIN_TEST_ID + '$'),
                ),
            ),
        ),
        build_config={'generator': 'Ninja', 'configuration': 'Release'},
        detectors=('none',),
        environment={'network': 'none'},
        collectors=('none',),
        build_steps=(
            ('cmake', '-S', '/src', '-B', '/work/build', '-G', 'Ninja',
             '-DCMAKE_BUILD_TYPE=Release'),
            ('cmake', '--build', '/work/build'),
        ),
    )


BUILTIN_RECIPE = _builtin_recipe()


def default_recipes():
    """Return a fresh registry of trusted built-in project recipes."""
    return {BUILTIN_RECIPE.recipe_id: BUILTIN_RECIPE}


def _validated_registry(recipes):
    registry = default_recipes() if recipes is None else recipes
    if not isinstance(registry, Mapping) or not registry:
        raise RecipeError('INVALID_RECIPE', 'recipe registry is invalid')
    for key, value in registry.items():
        if (not isinstance(key, str) or type(value) is not Recipe
                or value.recipe_id != key):
            raise RecipeError('INVALID_RECIPE', 'recipe registry entry is invalid')
    return registry


def get_recipe(recipe_id, *, recipes=None):
    """Look up one trusted recipe by ID; unknown/unavailable returns ``None``."""
    registry = _validated_registry(recipes)
    if not isinstance(recipe_id, str):
        return None
    return registry.get(recipe_id)


def _catalog_tests(catalog):
    if catalog is None:
        raise RecipeError('NO_APPROVED_TEST_CATALOG',
                          'approved test catalog is unavailable')
    if not isinstance(catalog, Mapping):
        raise RecipeError('NO_APPROVED_TEST_CATALOG',
                          'approved test catalog is invalid')
    if 'tests' in catalog:
        try:
            normalized = _execution_plan.validate_catalog(copy.deepcopy(dict(catalog)))
        except Exception:
            raise RecipeError('NO_APPROVED_TEST_CATALOG',
                              'approved test catalog is invalid') from None
        return normalized, {item['id']: item['path'] for item in normalized['tests']}
    result = {}
    for key, value in catalog.items():
        if not _valid_test_id(key) or not _valid_project_path(value):
            raise RecipeError('NO_APPROVED_TEST_CATALOG',
                              'approved test catalog entry is invalid')
        result[key] = value
    if not result:
        raise RecipeError('NO_APPROVED_TEST_CATALOG',
                          'approved test catalog is empty')
    return None, result


def resolve_for_plan(plan, *, catalog=None, recipes=None):
    """Return the fixed recipe allowed for ``plan`` and the trusted catalog.

    Raises :class:`RecipeError` with a stable code for every unavailable or
    unapproved combination.  The caller must map that to the structured
    ``NO_TEST_AVAILABLE`` response without authorizing or executing anything.
    """
    try:
        normalized_plan = _execution_plan.validate_plan(copy.deepcopy(plan))
    except Exception:
        raise RecipeError('INVALID_PLAN', 'engineering test plan is invalid') from None
    recipe = get_recipe(normalized_plan['recipe_id'], recipes=recipes)
    if recipe is None:
        raise RecipeError('NO_APPROVED_RECIPE',
                          'no approved build/test recipe exists for this plan')
    platform = (normalized_plan['platform']['os'],
                normalized_plan['platform']['architecture'])
    if platform not in recipe.platforms:
        raise RecipeError('RECIPE_PLATFORM_UNAVAILABLE',
                          'approved recipe does not support the plan platform')
    profile = normalized_plan['profiles'][0]
    if profile not in recipe.profiles:
        raise RecipeError('PROFILE_NOT_APPROVED',
                          'approved recipe does not support the selected profile')
    normalized_catalog, tests_map = _catalog_tests(catalog)
    if normalized_catalog is not None:
        for key in ('source_sha256', 'image_digest'):
            if normalized_catalog[key] != normalized_plan[key]:
                raise RecipeError('CATALOG_MISMATCH',
                                  'test catalog does not match the immutable plan')
        if (normalized_catalog['platform'] != normalized_plan['platform']
                or normalized_catalog['recipe_id'] != normalized_plan['recipe_id']):
            raise RecipeError('CATALOG_MISMATCH',
                              'test catalog does not match the immutable plan')
    for entry in recipe.tests:
        if entry.test_id not in tests_map:
            raise RecipeError('RECIPE_TEST_NOT_IN_CATALOG',
                              'recipe test is not present in the approved catalog')
        if tests_map[entry.test_id] != entry.path:
            raise RecipeError('TEST_PATH_NOT_APPROVED',
                              'recipe test path is not the catalog-approved path')
    for test_id in normalized_plan['test_ids']:
        if test_id not in recipe.test_ids:
            raise RecipeError('TEST_NOT_APPROVED',
                              'plan selects a test not approved by the fixed recipe')
        if tests_map.get(test_id) != recipe.test_paths[test_id]:
            raise RecipeError('TEST_PATH_NOT_APPROVED',
                              'selected test path is not catalog approved')
    return recipe


__all__ = [
    'ADAPTER_CMAKE_CTEST', 'BUILTIN_PROJECT_NAME', 'BUILTIN_RECIPE',
    'BUILTIN_RECIPE_ID', 'BUILTIN_TEST_ID', 'BUILTIN_TEST_PATH',
    'RECIPE_SCHEMA_VERSION', 'Recipe', 'RecipeError', 'RecipeTest',
    'default_recipes', 'get_recipe', 'resolve_for_plan', 'validate_argv',
]

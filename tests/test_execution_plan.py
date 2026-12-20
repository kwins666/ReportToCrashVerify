"""Contract tests for immutable data-only engineering test plans."""

import copy
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

import execution_plan as ep
import rtc
from cli_support import SCRIPTS, call, decoded_json_documents, invoke, reply_from


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = (ROOT / 'skills/report-to-crash-verify/schemas/'
               'execution-plan.schema.json')
SCHEMA_URL = 'https://json-schema.org/draft/2020-12/schema'
PROJECT_ID = 'a' * 64
RUN_ID = '20261219-121212'
SOURCE_SHA256 = 'sha256:' + '1' * 64
IMAGE_DIGEST = 'sha256:' + '2' * 64
POLICY_VERSION = 'rtc-execution-policy-v1'
RECIPE_ID = 'ctest-approved-v1'
PLATFORM = {'os': 'linux', 'architecture': 'amd64'}


def profile_limits(name):
    values = {
        'quick': (2, 4 * 1024 ** 3, 15 * 60, 1, 1),
        'standard': (4, 8 * 1024 ** 3, 60 * 60, 2, 2),
        'deep': (8, 16 * 1024 ** 3, 180 * 60, 3, 3),
    }
    cpu, memory, seconds, build_retries, test_retries = values[name]
    return {
        'cpu_count': cpu,
        'memory_bytes': memory,
        'max_duration_seconds': seconds,
        'build_retries': build_retries,
        'test_retries': test_retries,
    }


def sample_plan():
    return {
        'schema_version': 1,
        'project_id': PROJECT_ID,
        'run_id': RUN_ID,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': dict(PLATFORM),
        'recipe_id': RECIPE_ID,
        'test_ids': ['example-unit', 'example-integration'],
        'profiles': ['standard'],
        'limits': profile_limits('standard'),
        'policy_version': POLICY_VERSION,
    }


def sample_catalog():
    return {
        'schema_version': 1,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': dict(PLATFORM),
        'recipe_id': RECIPE_ID,
        'tests': [
            {'id': 'example-unit',
             'path': 'tests/approved/unit_test.cpp'},
            {'id': 'example-integration',
             'path': 'tests/approved/integration_test.cpp'},
            {'id': 'example-regression',
             'path': 'tests/approved/regression_test.cpp'},
        ],
        'profiles': {
            'quick': {
                'test_ids': ['example-unit'],
                'limits': profile_limits('quick'),
            },
            'standard': {
                'test_ids': ['example-unit', 'example-integration'],
                'limits': profile_limits('standard'),
            },
            'deep': {
                'test_ids': [
                    'example-regression', 'example-unit',
                    'example-integration',
                ],
                'limits': profile_limits('deep'),
            },
        },
    }


def sample_config():
    return {
        'schema_version': 1,
        'policy_version': POLICY_VERSION,
        'catalog': 'catalog.json',
    }


def canonical_plan_bytes(plan):
    return (json.dumps(plan, ensure_ascii=False, allow_nan=False,
                       sort_keys=True, indent=2) + '\n').encode('utf-8')


class PlanDataTestCase(unittest.TestCase):
    def assertPlanError(self, function, *args, **kwargs):
        with self.assertRaises(ep.PlanError):
            function(*args, **kwargs)


class PlanIdentityTests(PlanDataTestCase):
    def test_same_content_different_key_order_has_same_id(self):
        first = sample_plan()
        second = {
            'policy_version': POLICY_VERSION,
            'limits': {
                'test_retries': 2,
                'build_retries': 2,
                'max_duration_seconds': 3600,
                'memory_bytes': 8 * 1024 ** 3,
                'cpu_count': 4,
            },
            'profiles': ['standard'],
            'test_ids': ['example-unit', 'example-integration'],
            'recipe_id': RECIPE_ID,
            'platform': {'architecture': 'amd64', 'os': 'linux'},
            'image_digest': IMAGE_DIGEST,
            'source_sha256': SOURCE_SHA256,
            'run_id': RUN_ID,
            'project_id': PROJECT_ID,
            'schema_version': 1,
        }
        validated = ep.validate_plan(first)
        self.assertEqual(validated, ep.validate_plan(second))
        self.assertEqual(ep.plan_id(first), ep.plan_id(second))
        expected = hashlib.sha256(json.dumps(
            validated, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(',', ':')).encode('utf-8')).hexdigest()
        self.assertEqual(ep.plan_id(first), expected)
        self.assertRegex(ep.plan_id(first), r'^[0-9a-f]{64}$')
        self.assertNotIn('plan_id', validated)
        # Parsing JSON text does not depend on a filename or source path.
        self.assertEqual(
            ep.plan_id(ep.parse_plan_json(json.dumps(second))),
            ep.plan_id(ep.parse_plan_json(json.dumps(first).encode('utf-8'))),
        )

    def test_array_rules_are_stable_and_duplicates_rejected(self):
        plan = sample_plan()
        reordered = sample_plan()
        reordered['test_ids'].reverse()
        self.assertEqual(ep.validate_plan(plan)['test_ids'],
                         ep.validate_plan(reordered)['test_ids'])
        self.assertEqual(ep.plan_id(plan), ep.plan_id(reordered))
        duplicate = sample_plan()
        duplicate['test_ids'] = ['example-unit', 'example-unit']
        self.assertPlanError(ep.validate_plan, duplicate)
        for profiles in (
                [], ['standard', 'standard'], ['turbo'],
                ['quick', 'standard']):
            with self.subTest(profiles=profiles):
                invalid = sample_plan()
                invalid['profiles'] = profiles
                if profiles == ['quick', 'standard']:
                    # Even with matching limits, exactly one selected tier
                    # is required by the plan contract.
                    invalid['limits'] = profile_limits('quick')
                self.assertPlanError(ep.validate_plan, invalid)
        empty = sample_plan()
        empty['test_ids'] = []
        self.assertPlanError(ep.validate_plan, empty)

    def test_changing_a_plan_field_changes_the_id(self):
        baseline = ep.plan_id(sample_plan())
        changes = {
            'project_id': 'b' * 64,
            'run_id': '20261219-121213',
            'source_sha256': 'sha256:' + '3' * 64,
            'image_digest': 'sha256:' + '4' * 64,
            'platform': {'os': 'linux', 'architecture': 'arm64'},
            'recipe_id': 'ctest-approved-v2',
            'test_ids': ['example-unit'],
            'profiles': ['quick'],
            'policy_version': 'rtc-execution-policy-v2',
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                changed = sample_plan()
                changed[field] = value
                if field == 'profiles':
                    changed['limits'] = profile_limits('quick')
                self.assertNotEqual(ep.plan_id(changed), baseline)
        # Tighter effective limits are recorded distinctly from tier maxima
        # (user/admin/capacity caps may only reduce a tier).
        changed = sample_plan()
        changed['limits']['cpu_count'] -= 1
        self.assertNotEqual(ep.plan_id(changed), baseline)
        changed = sample_plan()
        changed['limits']['memory_bytes'] -= 1
        self.assertNotEqual(ep.plan_id(changed), baseline)
        changed = sample_plan()
        changed['limits']['build_retries'] = 0
        self.assertNotEqual(ep.plan_id(changed), baseline)

    def test_validation_returns_an_independent_copy(self):
        original = sample_plan()
        snapshot = copy.deepcopy(original)
        validated = ep.validate_plan(original)
        self.assertEqual(original, snapshot)
        validated['platform']['os'] = 'changed'
        validated['limits']['cpu_count'] = 99
        validated['test_ids'].append('extra')
        self.assertEqual(original, snapshot)


class PlanValidationTests(PlanDataTestCase):
    def test_unknown_fields_including_command_are_rejected_at_every_level(self):
        for field in ('command', 'argv', 'script', 'path', 'plan_id'):
            with self.subTest(location='top', field=field):
                invalid = sample_plan()
                invalid[field] = 'echo not-allowed'
                self.assertPlanError(ep.validate_plan, invalid)
        invalid = sample_plan()
        invalid['limits']['command'] = 'ctest'
        self.assertPlanError(ep.validate_plan, invalid)
        invalid = sample_plan()
        invalid['platform']['command'] = 'uname'
        self.assertPlanError(ep.validate_plan, invalid)
        invalid = sample_plan()
        invalid['test_ids'] = [{'id': 'example-unit', 'command': 'make test'}]
        self.assertPlanError(ep.validate_plan, invalid)

    def test_duplicate_json_keys_are_rejected_at_any_depth(self):
        text = json.dumps(sample_plan())
        top_duplicate = text[:-1] + ',"schema_version":1}'
        nested_duplicate = text.replace(
            '"cpu_count": 4', '"cpu_count": 4, "cpu_count": 4', 1)
        self.assertNotEqual(text, nested_duplicate)
        for name, document in (
                ('top', top_duplicate), ('nested', nested_duplicate)):
            with self.subTest(name=name):
                self.assertPlanError(ep.parse_plan_json, document)
                self.assertPlanError(ep.parse_plan_json,
                                     document.encode('utf-8'))

    def test_non_finite_or_non_utf8_plan_json_is_rejected(self):
        self.assertPlanError(ep.parse_plan_json,
                             '{"schema_version":NaN}')
        self.assertPlanError(ep.parse_plan_json, b'\xff\xfe')
        self.assertPlanError(ep.parse_plan_json, '[]')
        self.assertPlanError(ep.parse_plan_json, 'null')
        self.assertPlanError(ep.parse_plan_json, '{"x":1')
        self.assertPlanError(ep.parse_plan_json, None)

    def test_non_integer_limits_are_rejected(self):
        cases = (
            ('cpu_count', True), ('cpu_count', 4.0), ('cpu_count', '4'),
            ('cpu_count', 0), ('memory_bytes', None), ('memory_bytes', 1.5),
            ('memory_bytes', False), ('memory_bytes', -1),
            ('max_duration_seconds', '3600'),
            ('max_duration_seconds', 0),
            ('build_retries', -1), ('build_retries', '2'),
            ('test_retries', False), ('test_retries', 1.0),
            ('test_retries', -1),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                invalid = sample_plan()
                invalid['limits'][field] = value
                self.assertPlanError(ep.validate_plan, invalid)
        missing = sample_plan()
        missing['limits'].pop('memory_bytes')
        self.assertPlanError(ep.validate_plan, missing)
        invalid = sample_plan()
        invalid['limits'] = []
        self.assertPlanError(ep.validate_plan, invalid)
        for field, delta in (('cpu_count', 1), ('memory_bytes', 1),
                             ('max_duration_seconds', 1),
                             ('build_retries', 1), ('test_retries', 1)):
            with self.subTest(above_tier=field):
                invalid = sample_plan()
                invalid['limits'][field] += delta
                self.assertPlanError(ep.validate_plan, invalid)

    def test_required_fields_and_identifier_shapes_are_strict(self):
        required = tuple(sample_plan())
        for field in required:
            with self.subTest(missing=field):
                invalid = sample_plan()
                invalid.pop(field)
                self.assertPlanError(ep.validate_plan, invalid)
        cases = (
            ('schema_version', 2), ('schema_version', True),
            ('schema_version', '1'), ('project_id', 'A' * 64),
            ('project_id', 'a' * 63), ('project_id', 'a' * 64 + '\n'),
            ('run_id', '../escape'), ('run_id', ''),
            ('source_sha256', '1' * 64),
            ('source_sha256', 'sha256:' + 'A' * 64),
            ('image_digest', 'sha256:' + '2' * 63),
            ('platform', {'os': 'darwin', 'architecture': 'amd64'}),
            ('platform', {'os': 'linux', 'architecture': 'x86'}),
            ('platform', {'os': 'linux', 'architecture': 'amd64',
                          'variant': 'v8'}),
            ('recipe_id', ''), ('recipe_id', 'ctest approved'),
            ('policy_version', ''), ('policy_version', 'policy v1'),
            ('test_ids', ['example unit']), ('test_ids', ['../unit']),
        )
        for field, value in cases:
            with self.subTest(field=field):
                invalid = sample_plan()
                invalid[field] = value
                self.assertPlanError(ep.validate_plan, invalid)

    def test_schema_is_closed_draft_2020_12_with_required_design_fields(self):
        schema = json.loads(SCHEMA_PATH.read_text('utf-8'))
        self.assertEqual(schema['$schema'], SCHEMA_URL)
        Draft202012Validator.check_schema(schema)
        self.assertIs(schema['additionalProperties'], False)
        self.assertEqual(set(schema['required']), {
            'schema_version', 'project_id', 'run_id', 'source_sha256',
            'image_digest', 'platform', 'recipe_id', 'test_ids', 'profiles',
            'limits', 'policy_version',
        })
        self.assertNotIn('command', schema['properties'])

        def assert_closed(node):
            if isinstance(node, dict):
                if node.get('type') == 'object' and 'properties' in node:
                    self.assertIs(node.get('additionalProperties'), False,
                                  msg=str(node.get('title')))
                for value in node.values():
                    assert_closed(value)
            elif isinstance(node, list):
                for value in node:
                    assert_closed(value)

        assert_closed(schema)
        Draft202012Validator(schema).validate(ep.validate_plan(sample_plan()))


class CatalogAndBuildTests(PlanDataTestCase):
    def test_build_plan_uses_approved_catalog_and_selected_profile_only(self):
        catalog = sample_catalog()
        config = sample_config()
        plan = ep.build_plan(
            catalog, config, profile='standard', project_id=PROJECT_ID,
            run_id=RUN_ID)
        self.assertEqual(plan, {
            'schema_version': 1,
            'project_id': PROJECT_ID,
            'run_id': RUN_ID,
            'source_sha256': SOURCE_SHA256,
            'image_digest': IMAGE_DIGEST,
            'platform': PLATFORM,
            'recipe_id': RECIPE_ID,
            'test_ids': ['example-integration', 'example-unit'],
            'profiles': ['standard'],
            'limits': profile_limits('standard'),
            'policy_version': POLICY_VERSION,
        })
        serialized = json.dumps(plan)
        self.assertNotIn('tests/approved', serialized)
        self.assertNotIn('command', serialized)
        quick = ep.build_plan(
            catalog, config, profile='quick', project_id=PROJECT_ID,
            run_id=RUN_ID)
        deep = ep.build_plan(
            catalog, config, profile='deep', project_id=PROJECT_ID,
            run_id=RUN_ID)
        self.assertEqual(quick['limits'], profile_limits('quick'))
        self.assertEqual(deep['limits'], profile_limits('deep'))
        self.assertEqual(deep['test_ids'], [
            'example-integration', 'example-regression', 'example-unit'])
        self.assertEqual(len({ep.plan_id(plan), ep.plan_id(quick),
                              ep.plan_id(deep)}), 3)
        # The catalog filename and JSON key order are not plan content.
        second_config = sample_config()
        second_config['catalog'] = 'renamed-catalog.json'
        renamed = ep.build_plan(
            dict(reversed(list(sample_catalog().items()))), second_config,
            profile='standard', project_id=PROJECT_ID, run_id=RUN_ID)
        self.assertEqual(ep.plan_id(renamed), ep.plan_id(plan))

    def test_build_plan_only_accepts_approved_subset_of_profile_selection(self):
        catalog = sample_catalog()
        config = sample_config()
        narrowed = ep.build_plan(
            catalog, config, profile='standard', project_id=PROJECT_ID,
            run_id=RUN_ID, test_ids=['example-unit'])
        self.assertEqual(narrowed['test_ids'], ['example-unit'])
        for selection in (
                ['example-regression'], ['not-in-catalog'], [],
                ['example-unit', 'example-unit'], 'example-unit',
                [{'id': 'example-unit'}], None):
            with self.subTest(selection=selection):
                if selection is None:
                    # None explicitly means the full selected profile.
                    plan = ep.build_plan(
                        catalog, config, profile='standard',
                        project_id=PROJECT_ID, run_id=RUN_ID,
                        test_ids=None)
                    self.assertEqual(plan['test_ids'], [
                        'example-integration', 'example-unit'])
                    continue
                self.assertPlanError(
                    ep.build_plan, catalog, config, profile='standard',
                    project_id=PROJECT_ID, run_id=RUN_ID,
                    test_ids=selection)
        for profile in ('turbo', '', None, ['standard'], 'STANDARD'):
            with self.subTest(profile=profile):
                self.assertPlanError(
                    ep.build_plan, catalog, config, profile=profile,
                    project_id=PROJECT_ID, run_id=RUN_ID)
        self.assertPlanError(
            ep.build_plan, catalog, config, profile='standard',
            project_id=PROJECT_ID, run_id=RUN_ID, test_ids=[])
        # Full-profile selection (test_ids=None) remains valid.
        full = ep.build_plan(
            catalog, config, profile='standard', project_id=PROJECT_ID,
            run_id=RUN_ID, test_ids=None)
        self.assertEqual(full['test_ids'],
                         ['example-integration', 'example-unit'])
        self.assertPlanError(
            ep.build_plan, catalog, config, profile='standard',
            project_id='not-a-project-digest', run_id=RUN_ID)
        self.assertPlanError(
            ep.build_plan, catalog, config, profile='standard',
            project_id=PROJECT_ID, run_id='../escape')

    def test_catalog_and_config_reject_unknown_fields_including_commands(self):
        mutations = (
            lambda c: c.update(command='make test'),
            lambda c: c.update(path='tests/approved/unit_test.cpp'),
            lambda c: c['tests'][0].update(command='./unit'),
            lambda c: c['tests'][0].update(argv=['./unit']),
            lambda c: c['profiles']['standard'].update(command='ctest'),
            lambda c: c['profiles']['standard']['limits'].update(
                command='ctest'),
            lambda c: c['profiles']['standard']['limits'].update(disk=1),
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(catalog_mutation=index):
                catalog = sample_catalog()
                mutation(catalog)
                self.assertPlanError(ep.validate_catalog, catalog)
                self.assertPlanError(
                    ep.build_plan, catalog, sample_config(), profile='standard',
                    project_id=PROJECT_ID, run_id=RUN_ID)
        for field, value in (
                ('command', 'make test'), ('profile', 'standard'),
                ('catalog', 12)):
            with self.subTest(config_field=field):
                config = sample_config()
                config[field] = value
                self.assertPlanError(ep.validate_config, config)
                self.assertPlanError(
                    ep.build_plan, sample_catalog(), config,
                    profile='standard', project_id=PROJECT_ID, run_id=RUN_ID)

    def test_catalog_paths_are_canonical_project_relative_and_contained(self):
        for path in (
                '../outside.cpp', '/etc/passwd', 'tests\\approved\\unit.cpp',
                'tests//approved/unit_test.cpp', 'tests/./approved/unit_test.cpp',
                'tests/approved/%2e%2e/outside.cpp', '', ' tests/approved/x.cpp',
                'tests/approved/x.cpp ', 'C:/outside.cpp'):
            with self.subTest(path=path):
                catalog = sample_catalog()
                catalog['tests'][0]['path'] = path
                self.assertPlanError(ep.validate_catalog, catalog)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / 'project'
            (project / 'tests/approved').mkdir(parents=True)
            for approved in ('unit_test.cpp', 'integration_test.cpp',
                             'regression_test.cpp'):
                (project / 'tests/approved' / approved).write_text(
                    '// harmless fixture\n', 'utf-8')
            outside = root / 'outside.cpp'
            outside.write_text('// harmless\n', 'utf-8')
            os.symlink(outside, project / 'tests/approved/escape_test.cpp')
            catalog = sample_catalog()
            catalog['tests'][0]['path'] = 'tests/approved/escape_test.cpp'
            self.assertPlanError(
                ep.validate_catalog, catalog, project_root=project)
            catalog['tests'][0]['path'] = 'tests/approved/unit_test.cpp'
            self.assertEqual(
                ep.validate_catalog(catalog, project_root=project)['tests'],
                ep.validate_catalog(catalog)['tests'])

    def test_catalog_profiles_and_types_are_strict(self):
        mutations = (
            lambda c: c['profiles'].pop('quick'),
            lambda c: c['profiles'].update(extra={
                'test_ids': ['example-unit'],
                'limits': profile_limits('quick')}),
            lambda c: c['profiles'].update(turbo={
                'test_ids': ['example-unit'],
                'limits': profile_limits('quick')}),
            lambda c: c['profiles']['standard'].update(
                test_ids=['not-approved']),
            lambda c: c['profiles']['standard'].update(test_ids=[]),
            lambda c: c['profiles']['standard'].update(
                test_ids=['example-unit', 'example-unit']),
            lambda c: c['profiles']['standard']['limits'].update(
                cpu_count=True),
            lambda c: c['profiles']['standard']['limits'].update(
                cpu_count=4.0),
            lambda c: c['profiles']['standard']['limits'].update(cpu_count=0),
            lambda c: c['profiles']['standard']['limits'].update(
                build_retries=-1),
            lambda c: c['profiles']['standard']['limits'].update(
                test_retries='2'),
            lambda c: c['profiles']['standard']['limits'].pop('memory_bytes'),
            lambda c: c.update(tests=[]),
            lambda c: c['tests'].append(dict(c['tests'][0])),
            lambda c: c['tests'][0].pop('path'),
            lambda c: c.update(schema_version=2),
            lambda c: c.update(schema_version=True),
            lambda c: c.update(source_sha256='1' * 64),
            lambda c: c.update(image_digest='sha256:' + 'A' * 64),
            lambda c: c.update(platform={'os': 'darwin', 'architecture': 'amd64'}),
            lambda c: c.update(platform={'os': 'linux', 'architecture': 'x86'}),
            lambda c: c.update(recipe_id=''),
            lambda c: c.update(recipe_id='ctest test'),
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(catalog_mutation=index):
                catalog = sample_catalog()
                mutation(catalog)
                self.assertPlanError(ep.validate_catalog, catalog)
        for field in tuple(sample_config()):
            with self.subTest(missing_config=field):
                config = sample_config()
                config.pop(field)
                self.assertPlanError(ep.validate_config, config)
        for catalog_path in (
                '../catalog.json', '/etc/passwd', '',
                'nested/../catalog.json', 'catalog.yaml'):
            with self.subTest(catalog_path=catalog_path):
                config = sample_config()
                config['catalog'] = catalog_path
                self.assertPlanError(ep.validate_config, config)
        for field, value in (
                ('schema_version', True), ('schema_version', 2),
                ('policy_version', ''), ('policy_version', 'policy version')):
            with self.subTest(config_field=field, value=value):
                config = sample_config()
                config[field] = value
                self.assertPlanError(ep.validate_config, config)


class PlanStorageTests(PlanDataTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.run_dir = (self.root / 'run').resolve()
        self.run_dir.mkdir()
        self.plan = ep.build_plan(
            sample_catalog(), sample_config(), profile='standard',
            project_id=PROJECT_ID, run_id=RUN_ID)

    def test_persist_plan_is_idempotent_and_load_plan_verifies_bytes(self):
        first = ep.persist_plan(self.run_dir, self.plan)
        identifier = ep.plan_id(self.plan)
        expected_path = self.run_dir / 'execution/plans' / (identifier + '.json')
        self.assertEqual(first['plan_id'], identifier)
        self.assertEqual(first['plan_ref'],
                         'execution/plans/' + identifier + '.json')
        self.assertEqual(Path(first['plan_path']), expected_path.resolve())
        self.assertEqual(
            (first['created'], first['changed'], first['persisted']),
            (True, True, True))
        payload = canonical_plan_bytes(ep.validate_plan(self.plan))
        self.assertEqual(expected_path.read_bytes(), payload)
        self.assertEqual(ep.load_plan(expected_path), ep.validate_plan(self.plan))
        self.assertEqual(
            sorted(p.name for p in expected_path.parent.iterdir()),
            [identifier + '.json'])
        before = (expected_path.stat().st_mtime_ns, expected_path.read_bytes())
        second = ep.persist_plan(self.run_dir, self.plan)
        self.assertEqual(second, {
            'plan_id': identifier, 'plan_ref': first['plan_ref'],
            'plan_path': first['plan_path'],
            'created': False, 'changed': False, 'persisted': True,
        })
        self.assertEqual(
            (expected_path.stat().st_mtime_ns, expected_path.read_bytes()),
            before)
        expected_path.write_text('{}\n', 'utf-8')
        with self.assertRaises(rtc.CommandError) as caught:
            ep.load_plan(expected_path)
        self.assertEqual(caught.exception.code, 'STATE_CONFLICT')
        self.assertEqual(expected_path.read_text('utf-8'), '{}\n')
        with self.assertRaises(rtc.CommandError) as caught:
            ep.persist_plan(self.run_dir, self.plan)
        self.assertEqual(caught.exception.code, 'STATE_CONFLICT')
        self.assertEqual(expected_path.read_text('utf-8'), '{}\n')

    def test_failed_atomic_install_leaves_no_plan_or_temporary_file(self):
        with mock.patch.object(ep.os, 'link',
                               side_effect=OSError('injected failure')):
            with self.assertRaises(OSError):
                ep.persist_plan(self.run_dir, self.plan)
        plans_dir = self.run_dir / 'execution/plans'
        self.assertTrue(plans_dir.is_dir())
        self.assertEqual(list(plans_dir.iterdir()), [])

    def test_symlinked_plan_directory_or_target_is_rejected(self):
        outside = self.root / 'outside'
        outside.mkdir()
        execution = self.run_dir / 'execution'
        execution.mkdir()
        os.symlink(outside, execution / 'plans')
        with self.assertRaises(rtc.CommandError) as caught:
            ep.persist_plan(self.run_dir, self.plan)
        self.assertEqual(caught.exception.code, 'STATE_CONFLICT')
        self.assertEqual(list(outside.iterdir()), [])
        (execution / 'plans').unlink()
        plans_dir = execution / 'plans'
        plans_dir.mkdir()
        target = outside / 'target.json'
        target.write_text('outside\n', 'utf-8')
        os.symlink(target, plans_dir / (ep.plan_id(self.plan) + '.json'))
        with self.assertRaises(rtc.CommandError) as caught:
            ep.persist_plan(self.run_dir, self.plan)
        self.assertEqual(caught.exception.code, 'STATE_CONFLICT')
        self.assertEqual(target.read_text('utf-8'), 'outside\n')
        self.assertEqual(
            sorted(p.name for p in plans_dir.iterdir()),
            [ep.plan_id(self.plan) + '.json'])


class PlanCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.docker_marker = self.root / 'docker-called'
        shim = self.bin / 'docker'
        shim.write_text(
            '#!/bin/sh\nprintf called > "' + str(self.docker_marker)
            + '"\nexit 0\n', 'utf-8')
        shim.chmod(0o700)
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.env['PATH'] = str(self.bin)
        self.maxDiff = None
        reply = self.call('init', '--project', str(self.project), code=0)
        self.run_id = reply['run_id']
        self.run_dir = Path(reply['data']['run_dir'])
        self.workspace = self.project / '.report-to-crash-verify'

    def call(self, *args, code=0, project=None, root=None):
        return call(
            self.project if root is None else root, *args, code=code,
            env=self.env)

    def write_inputs(self, *, project=None, config=None, catalog=None,
                     workspace=None):
        project = self.project if project is None else Path(project)
        if workspace is None:
            workspace = project / '.report-to-crash-verify'
        execution = Path(workspace) / 'execution'
        execution.mkdir(parents=True, exist_ok=True)
        catalog = sample_catalog() if catalog is None else catalog
        config = sample_config() if config is None else config
        (execution / 'catalog.json').write_text(
            json.dumps(catalog), 'utf-8')
        (execution / 'config.json').write_text(
            json.dumps(config), 'utf-8')
        # The catalog's approved project-relative paths must be real files.
        for item in catalog.get('tests', []):
            path = item.get('path') if isinstance(item, dict) else None
            if not isinstance(path, str) or not path or path.startswith('/'):
                continue
            candidate = project / path
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                if not candidate.exists():
                    candidate.write_text('// harmless fixture\n', 'utf-8')
            except OSError:
                pass

    @staticmethod
    def snapshot(root):
        root = Path(root)
        result = {}
        if not root.exists():
            return result
        for path in sorted(root.rglob('*')):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                result[rel] = ('link', os.readlink(path))
            elif path.is_dir():
                result[rel] = ('dir',)
            else:
                result[rel] = (
                    'file', hashlib.sha256(path.read_bytes()).hexdigest(),
                    path.stat().st_mtime_ns)
        return result

    def plans_dir(self):
        return self.run_dir / 'execution/plans'

    def plan_file(self, identifier):
        return self.plans_dir() / (identifier + '.json')

    @staticmethod
    def plan_file_in(run_dir, reply):
        return Path(reply['data']['plan_path'])

    def test_plan_persists_canonical_data_once_with_single_json_envelope(self):
        self.write_inputs()
        state_before = (self.run_dir / 'state.json').read_bytes()
        metadata_before = (self.run_dir / 'metadata.json').read_bytes()
        process = invoke(
            self.project, 'plan', '--profile', 'standard',
            '--project', str(self.project), '--run', self.run_id,
            env=self.env)
        reply = reply_from(process, code=0)
        self.assertEqual(decoded_json_documents(process.stdout), [reply])
        self.assertEqual(process.stderr, '')
        data = reply['data']
        self.assertEqual(reply['run_id'], self.run_id)
        self.assertEqual(reply['warnings'], [])
        self.assertEqual(reply['errors'], [])
        expected = ep.build_plan(
            sample_catalog(), sample_config(), profile='standard',
            project_id=data['project_id'], run_id=self.run_id)
        identifier = ep.plan_id(expected)
        self.assertEqual(data['status'], 'PLANNED')
        self.assertEqual(data['plan_id'], identifier)
        self.assertEqual(data['plan'], expected)
        self.assertEqual(data['plan_ref'],
                         'execution/plans/' + identifier + '.json')
        self.assertEqual(Path(data['plan_path']),
                         self.plan_file(identifier).resolve())
        self.assertEqual(
            (data['created'], data['changed'], data['persisted']),
            (True, True, True))
        self.assertIs(data['executed'], False)
        self.assertEqual(data['approval'],
                         {'status': 'NOT_REQUESTED', 'required': True})
        self.assertEqual(data['gaps'], [])
        self.assertEqual(data['profile'], 'standard')
        self.assertEqual(data['plan_id'], hashlib.sha256(
            json.dumps(data['plan'], ensure_ascii=False, allow_nan=False,
                       sort_keys=True, separators=(',', ':')).encode('utf-8')
        ).hexdigest())
        self.assertEqual(
            self.plan_file(identifier).read_bytes(),
            canonical_plan_bytes(data['plan']))
        self.assertEqual(
            [p.relative_to(self.run_dir).as_posix()
             for p in self.run_dir.rglob('*') if p.is_file()
             and p.relative_to(self.run_dir).as_posix().startswith('execution/')],
            ['execution/plans/' + identifier + '.json'])
        self.assertFalse((self.run_dir / 'execution/jobs').exists())
        self.assertFalse((self.run_dir / 'execution/history').exists())
        self.assertEqual((self.run_dir / 'state.json').read_bytes(), state_before)
        self.assertEqual((self.run_dir / 'metadata.json').read_bytes(),
                         metadata_before)
        self.assertFalse(self.docker_marker.exists())
        # Omitting --project resolves the same project from the cwd.
        snapshot = self.snapshot(self.run_dir)
        reply = self.call('plan', '--profile', 'standard', '--run', self.run_id)
        self.assertEqual(reply['data']['plan_id'], identifier)
        self.assertEqual(
            (reply['data']['created'], reply['data']['changed'],
             reply['data']['persisted']),
            (False, False, True))
        self.assertIs(reply['data']['executed'], False)
        self.assertEqual(self.snapshot(self.run_dir), snapshot)
        self.assertEqual(
            [p.name for p in (self.workspace / 'runs').iterdir()],
            [self.run_id])
        self.assertFalse(self.docker_marker.exists())

    def test_each_profile_has_its_own_immutable_plan_and_limits(self):
        self.write_inputs()
        catalog = sample_catalog()
        config = sample_config()
        seen = set()
        for profile in ('quick', 'standard', 'deep'):
            with self.subTest(profile=profile):
                reply = self.call(
                    'plan', '--profile', profile, '--project',
                    str(self.project), '--run', self.run_id)
                data = reply['data']
                expected = ep.build_plan(
                    catalog, config, profile=profile,
                    project_id=data['project_id'], run_id=self.run_id)
                self.assertEqual(data['plan'], expected)
                self.assertEqual(data['plan_id'], ep.plan_id(expected))
                self.assertEqual(data['plan']['profiles'], [profile])
                self.assertEqual(data['plan']['limits'],
                                 profile_limits(profile))
                self.assertEqual(data['plan']['test_ids'],
                                 sorted(catalog['profiles'][profile]['test_ids']))
                self.assertTrue(data['created'])
                self.assertEqual(data['status'], 'PLANNED')
                self.assertIs(data['executed'], False)
                seen.add(data['plan_id'])
        self.assertEqual(len(seen), 3)
        self.assertEqual(
            sorted(p.name for p in self.plans_dir().iterdir()),
            sorted(identifier + '.json' for identifier in seen))
        self.assertFalse(self.docker_marker.exists())

    def test_plan_id_ignores_catalog_filename_and_json_key_order(self):
        execution = self.workspace / 'execution'
        execution.mkdir(parents=True)
        first_catalog = json.dumps(sample_catalog())
        second_catalog = json.dumps(dict(reversed(list(
            sample_catalog().items()))), indent=4)
        (execution / 'first.json').write_text(first_catalog, 'utf-8')
        (execution / 'second.json').write_text(second_catalog, 'utf-8')
        for item in sample_catalog()['tests']:
            candidate = self.project / item['path']
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_text('// harmless fixture\n', 'utf-8')
        config = sample_config()
        config['catalog'] = 'first.json'
        (execution / 'config.json').write_text(json.dumps(config), 'utf-8')
        first = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id)
        snapshot = self.snapshot(self.run_dir)
        config['catalog'] = 'second.json'
        (execution / 'config.json').write_text(json.dumps(config), 'utf-8')
        second = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id)
        self.assertEqual(first['data']['plan_id'], second['data']['plan_id'])
        self.assertTrue(first['data']['created'])
        self.assertFalse(second['data']['created'])
        self.assertFalse(second['data']['changed'])
        self.assertEqual(self.snapshot(self.run_dir), snapshot)
        self.assertEqual(
            [p.name for p in self.plans_dir().iterdir()],
            [first['data']['plan_id'] + '.json'])

    def test_missing_inputs_return_structured_gaps_and_write_nothing(self):
        self.write_inputs()
        execution = self.workspace / 'execution'
        (execution / 'config.json').unlink()
        before = self.snapshot(self.run_dir)
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertFalse(reply['success'])
        self.assertEqual(reply['run_id'], self.run_id)
        self.assertEqual(reply['errors'], [{
            'code': 'MISSING_MATERIAL',
            'message': 'engineering test plan is blocked by missing inputs',
        }])
        data = reply['data']
        self.assertEqual(data['status'], 'BLOCKED')
        self.assertIsNone(data['plan'])
        self.assertIsNone(data['plan_id'])
        self.assertIsNone(data['plan_ref'])
        self.assertIsNone(data['plan_path'])
        self.assertEqual(
            (data['created'], data['changed'], data['persisted']),
            (False, False, False))
        self.assertIs(data['executed'], False)
        self.assertEqual(data['approval'],
                         {'status': 'NOT_REQUESTED', 'required': True})
        self.assertEqual(
            [gap['code'] for gap in data['gaps']],
            ['EXECUTION_CONFIG_MISSING'])
        self.assertTrue(all(gap['next_action'] for gap in data['gaps']))
        self.assertEqual(self.snapshot(self.run_dir), before)
        self.assertFalse((self.run_dir / 'execution').exists())
        self.assertFalse((self.workspace / 'runs' / self.run_id
                          / 'execution').exists())
        # A config that names a missing catalog is a catalog gap as well.
        (execution / 'config.json').write_text(
            json.dumps(sample_config()), 'utf-8')
        (execution / 'catalog.json').unlink()
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertFalse(reply['success'])
        self.assertEqual(reply['data']['status'], 'BLOCKED')
        self.assertIsNone(reply['data']['plan_id'])
        self.assertIs(reply['data']['persisted'], False)
        self.assertEqual([gap['code'] for gap in reply['data']['gaps']],
                         ['EXECUTION_CATALOG_MISSING'])
        self.assertEqual(self.snapshot(self.run_dir), before)
        self.assertFalse((self.run_dir / 'execution').exists())
        self.assertFalse(self.docker_marker.exists())

    def test_invalid_catalog_or_config_conflicts_without_creating_a_plan(self):
        self.write_inputs()
        execution = self.workspace / 'execution'
        before = self.snapshot(self.run_dir)
        invalid_catalog = sample_catalog()
        invalid_catalog['command'] = 'SECRET-COMMAND-NOT-ALLOWED'
        (execution / 'catalog.json').write_text(
            json.dumps(invalid_catalog), 'utf-8')
        process = invoke(
            self.project, 'plan', '--profile', 'standard',
            '--project', str(self.project), '--run', self.run_id,
            env=self.env)
        reply = reply_from(process, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertNotIn('SECRET-COMMAND-NOT-ALLOWED', process.stdout)
        self.assertNotIn('SECRET-COMMAND-NOT-ALLOWED', process.stderr)
        self.assertEqual(self.snapshot(self.run_dir), before)
        self.assertFalse((self.run_dir / 'execution').exists())
        # Duplicate JSON keys are also rejected before any plan is built.
        duplicate = (execution / 'catalog.json').read_text('utf-8')
        duplicate = duplicate[:-1] + ',"command":"SECRET-COMMAND-NOT-ALLOWED"}'
        (execution / 'catalog.json').write_text(duplicate, 'utf-8')
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.snapshot(self.run_dir), before)
        self.assertFalse((self.run_dir / 'execution').exists())
        # A valid catalog with an invalid config is equally inert.
        (execution / 'catalog.json').write_text(
            json.dumps(sample_catalog()), 'utf-8')
        config = sample_config()
        config['command'] = 'SECRET-CONFIG-NOT-ALLOWED'
        (execution / 'config.json').write_text(json.dumps(config), 'utf-8')
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.snapshot(self.run_dir), before)
        self.assertFalse((self.run_dir / 'execution').exists())
        # An escaping catalog path in the config is not followed.
        config = sample_config()
        config['catalog'] = '../outside.json'
        (execution / 'config.json').write_text(json.dumps(config), 'utf-8')
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertFalse((self.run_dir / 'execution').exists())

    def test_plan_requires_existing_explicit_run_and_matching_project(self):
        self.write_inputs()
        missing_run = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), code=2)
        self.assertEqual(missing_run['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertIsNone(missing_run['run_id'])
        for run_id in ('../escape', 'not-a-run-at-all', ''):
            with self.subTest(run_id=run_id):
                reply = self.call(
                    'plan', '--profile', 'standard', '--project',
                    str(self.project), '--run', run_id, code=3 if run_id not in
                    ('../escape', '') else 2)
                self.assertIn(reply['errors'][0]['code'],
                              ('BAD_ARGUMENTS', 'MISSING_MATERIAL'))
                self.assertIsNone(reply['run_id'])
        self.assertFalse((self.run_dir / 'execution').exists())
        self.assertFalse(self.docker_marker.exists())
        # An existing run of another project is not selected through its ID.
        # Both projects share an explicit workspace so their run IDs can
        # collide without any directory-name heuristic.
        shared = self.root / 'shared-workspace'
        shared.mkdir()
        first_project = self.root / 'first-project'
        first_project.mkdir()
        other = self.root / 'other-project'
        other.mkdir()
        first_reply = self.call(
            'init', '--project', str(first_project), '--output', str(shared),
            root=first_project)
        other_reply = self.call(
            'init', '--project', str(other), '--output', str(shared), root=other)
        first_run = first_reply['run_id']
        other_run = other_reply['run_id']
        self.assertNotEqual(first_run, other_run)
        self.write_inputs(project=first_project, workspace=shared)
        self.write_inputs(project=other, workspace=shared)
        first_dir = Path(first_reply['data']['run_dir'])
        other_dir = Path(other_reply['data']['run_dir'])
        first_before, other_before = (self.snapshot(first_dir),
                                      self.snapshot(other_dir))
        reply = self.call(
            'plan', '--profile', 'standard', '--project', str(other),
            '--output', str(shared), '--run', first_run, code=3)
        # locate_run refuses a run of another project as a state conflict;
        # the request never falls back to the other project's run.
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertIsNone(reply['run_id'])
        self.assertEqual(self.snapshot(first_dir), first_before)
        self.assertEqual(self.snapshot(other_dir), other_before)
        self.assertFalse((first_dir / 'execution').exists())
        self.assertFalse((other_dir / 'execution').exists())
        # A path-string trick in the run ID does not escape to a run in
        # another project with the same ID.
        for run_id in ('../' + first_run, first_run + '/../../x'):
            reply = self.call(
                'plan', '--profile', 'standard', '--project', str(other),
                '--output', str(shared), '--run', run_id, code=2)
            self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.snapshot(first_dir), first_before)
        # The run's own project works even though another project exists in
        # the same workspace.
        reply = self.call(
            'plan', '--profile', 'standard', '--project', str(other),
            '--output', str(shared), '--run', other_run)
        self.assertEqual(reply['run_id'], other_run)
        self.assertEqual(reply['data']['project_id'],
                         other_reply['data']['project_id'])
        self.assertNotEqual(reply['data']['project_id'],
                            first_reply['data']['project_id'])
        self.assertEqual(self.snapshot(first_dir), first_before)
        self.assertTrue(self.plan_file_in(other_dir, reply).is_file())
        self.assertFalse((first_dir / 'execution').exists())
        # A run with a project even more unrelated is also refused.
        reply = self.call(
            'plan', '--profile', 'standard', '--project', str(self.project),
            '--run', other_run, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'MISSING_MATERIAL')
        for bad_profile in ('turbo', '', 'STANDARD'):
            with self.subTest(profile=bad_profile):
                self.call(
                    'plan', '--profile', bad_profile, '--project',
                    str(self.project), '--run', self.run_id, code=2)
        duplicate_option = invoke(
            self.project, 'plan', '--profile', 'standard', '--run',
            self.run_id, '--run', self.run_id, env=self.env)
        reply = reply_from(duplicate_option, code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse((self.run_dir / 'execution').exists())

    def test_tampered_or_symlinked_plan_path_is_never_overwritten(self):
        self.write_inputs()
        first = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id)
        target = Path(first['data']['plan_path'])
        altered = b'{"tampered": true}\n'
        target.write_bytes(altered)
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertIsNone(reply['run_id'])
        self.assertEqual(target.read_bytes(), altered)
        self.assertEqual([p.name for p in self.plans_dir().iterdir()],
                         [target.name])
        # A symlinked plans directory is not followed for a fresh plan.
        shutil.rmtree(self.plans_dir())
        outside = self.root / 'outside'
        outside.mkdir()
        os.symlink(outside, self.plans_dir())
        reply = self.call(
            'plan', '--profile', 'quick', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(list(outside.iterdir()), [])
        self.plans_dir().unlink()
        self.plans_dir().mkdir()
        foreign = outside / 'target.json'
        foreign.write_bytes(b'outside\n')
        os.symlink(foreign, self.plan_file(ep.plan_id(first['data']['plan'])))
        reply = self.call(
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id, code=3)
        self.assertEqual(reply['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(foreign.read_bytes(), b'outside\n')
        self.assertFalse(self.docker_marker.exists())

    def test_concurrent_plan_submissions_create_exactly_one_identical_file(self):
        self.write_inputs()
        arguments = (
            'plan', '--profile', 'standard', '--project',
            str(self.project), '--run', self.run_id)

        def submit_one(_index):
            return reply_from(invoke(
                self.project, *arguments, env=self.env, timeout=30), code=0)

        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(submit_one, range(4)))
        identifiers = {reply['data']['plan_id'] for reply in replies}
        self.assertEqual(len(identifiers), 1)
        identifier = next(iter(identifiers))
        self.assertEqual(sum(1 for reply in replies
                             if reply['data']['created']), 1)
        self.assertEqual(sum(1 for reply in replies
                             if reply['data']['changed']), 1)
        self.assertTrue(all(reply['data']['persisted'] for reply in replies))
        self.assertTrue(all(reply['data']['executed'] is False
                            for reply in replies))
        self.assertEqual([p.name for p in self.plans_dir().iterdir()],
                         [identifier + '.json'])
        self.assertEqual(
            self.plan_file(identifier).read_bytes(),
            canonical_plan_bytes(replies[0]['data']['plan']))
        self.assertEqual(
            [p.name for p in self.plans_dir().iterdir()
             if p.name != identifier + '.json'], [])
        self.assertEqual(len(list(self.plans_dir().iterdir())), 1)
        self.assertEqual(
            [p.name for p in (self.workspace / 'runs').iterdir()],
            [self.run_id])
        self.assertFalse(self.docker_marker.exists())


if __name__ == '__main__':
    unittest.main()

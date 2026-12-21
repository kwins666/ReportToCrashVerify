"""Contract tests for attribution opinions, comparisons, and their schema."""

import copy
import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from attribution import OWNERS, compare


SCHEMA_PATH = (ROOT / 'skills' / 'report-to-crash-verify' / 'schemas'
               / 'attribution.schema.json')
DIGEST_A = 'a' * 64
DIGEST_B = 'b' * 64
COMMON_FIELDS = (
    'version', 'id', 'run_id', 'finding_id', 'kind', 'created_at',
    'actor', 'dependencies',
)
OPINIONS = frozenset(
    'TARGET HARNESS DEPENDENCY SANITIZER '
    'ENVIRONMENT MIXED UNDETERMINED'.split())
KINDS = ('EXECUTOR', 'BLIND', 'COMPARISON', 'ADJUDICATION')


def base_record(kind):
    return {
        'version': 1,
        'id': 'ATT-0001',
        'run_id': '20261221-101010',
        'finding_id': 'FIND-001',
        'kind': kind,
        'created_at': '2026-12-21T02:00:00Z',
        'actor': 'reviewer-1',
        'dependencies': [{'id': 'finding-version-1', 'sha256': DIGEST_A}],
    }


def opinion(kind='EXECUTOR'):
    value = base_record(kind)
    value.update({
        'owner': 'TARGET',
        'confidence': 'HIGH',
        'private_reason': 'PRIVATE_SENTINEL reasoning for the reviewer only',
        'public_basis': 'public summary',
    })
    return value


def comparison():
    value = base_record('COMPARISON')
    value.update({
        'opinions': [
            {'id': 'ATT-EXECUTOR', 'sha256': DIGEST_A},
            {'id': 'ATT-BLIND', 'sha256': DIGEST_B},
        ],
        'disagreement': {'fields': ['owner']},
        'public_difference': 'The reviews name different owners.',
    })
    return value


def adjudication():
    return base_record('ADJUDICATION')


def valid_records():
    return [opinion('EXECUTOR'), opinion('BLIND'), comparison(),
            adjudication()]


class ComparisonTests(unittest.TestCase):

    def test_comparison(self):
        for a, b, expected in [
            ('TARGET', None, 'PENDING'),
            ('TARGET', 'TARGET', 'AGREED'),
            ('UNDETERMINED', 'UNDETERMINED', 'UNDETERMINED'),
            ('TARGET', 'UNDETERMINED', 'ATTRIBUTION_CONFLICT'),
            ('TARGET', 'HARNESS', 'ATTRIBUTION_CONFLICT'),
        ]:
            self.assertEqual(compare(a, b), expected)
            self.assertEqual(compare(b, a), expected)

    def test_owners_are_only_the_attribution_opinions(self):
        self.assertEqual(OPINIONS, set(OWNERS))

    def test_record_states_are_not_opinions(self):
        for state in ('PENDING', 'AGREED', 'ATTRIBUTION_CONFLICT', 'STALE'):
            with self.subTest(state=state):
                with self.assertRaises(ValueError):
                    compare(state, 'TARGET')
                with self.assertRaises(ValueError):
                    compare('TARGET', state)

    def test_unknown_opinions_are_rejected_in_either_position(self):
        for left, right in (
            ('MAYBE', 'TARGET'),
            ('TARGET', 'MAYBE'),
            ('', 'TARGET'),
            (None, 'MAYBE'),
            ('MAYBE', None),
        ):
            with self.subTest(left=left, right=right):
                with self.assertRaises(ValueError):
                    compare(left, right)


class AttributionSchemaTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
        cls.validator = Draft202012Validator(cls.schema)

    def assertValidRecord(self, record):
        problems = [
            (list(error.path), error.message)
            for error in self.validator.iter_errors(record)
        ]
        self.assertEqual([], problems)

    def assertInvalidRecord(self, record):
        self.assertTrue(
            list(self.validator.iter_errors(record)),
            'record should be rejected by the attribution schema',
        )

    def test_schema_is_draft_2020_12_with_one_branch_per_kind(self):
        self.assertEqual(
            'https://json-schema.org/draft/2020-12/schema',
            self.schema['$schema'])
        Draft202012Validator.check_schema(self.schema)
        self.assertEqual(4, len(self.schema['oneOf']))
        branches = set()
        for entry in self.schema['oneOf']:
            self.assertIn('$ref', entry)
            name = entry['$ref'].rsplit('/', 1)[-1]
            branches.add(
                self.schema['$defs'][name]['properties']['kind']['const'])
        self.assertEqual(set(KINDS), branches)

    def test_each_kind_has_a_valid_record(self):
        for record in valid_records():
            with self.subTest(kind=record['kind']):
                self.assertValidRecord(record)

    def test_common_fields_are_required_for_every_kind(self):
        factories = (
            ('EXECUTOR', lambda: opinion('EXECUTOR')),
            ('BLIND', lambda: opinion('BLIND')),
            ('COMPARISON', comparison),
            ('ADJUDICATION', adjudication),
        )
        for kind, factory in factories:
            for field in COMMON_FIELDS:
                record = factory()
                del record[field]
                with self.subTest(kind=kind, field=field):
                    self.assertInvalidRecord(record)

    def test_version_is_the_integer_one(self):
        for bad in (2, 0, '1', None, True):
            record = opinion()
            record['version'] = bad
            with self.subTest(version=bad):
                self.assertInvalidRecord(record)

    def test_owner_is_required_and_never_defaults_to_target(self):
        for kind in ('EXECUTOR', 'BLIND'):
            record = opinion(kind)
            del record['owner']
            with self.subTest(kind=kind):
                self.assertInvalidRecord(record)

    def test_opinion_requires_confidence_and_private_reason(self):
        for kind in ('EXECUTOR', 'BLIND'):
            for field in ('confidence', 'private_reason'):
                record = opinion(kind)
                del record[field]
                with self.subTest(kind=kind, field=field):
                    self.assertInvalidRecord(record)

    def test_public_basis_is_optional_for_both_opinion_kinds(self):
        for kind in ('EXECUTOR', 'BLIND'):
            record = opinion(kind)
            del record['public_basis']
            with self.subTest(kind=kind):
                self.assertValidRecord(record)

    def test_every_owner_and_confidence_value_is_accepted(self):
        for owner in sorted(OWNERS):
            record = opinion()
            record['owner'] = owner
            with self.subTest(owner=owner):
                self.assertValidRecord(record)
        for confidence in ('LOW', 'MEDIUM', 'HIGH'):
            record = opinion()
            record['confidence'] = confidence
            with self.subTest(confidence=confidence):
                self.assertValidRecord(record)

    def test_unknown_enums_are_rejected(self):
        for field, value in (
            ('owner', 'PENDING'),
            ('owner', 'AGREED'),
            ('owner', 'STALE'),
            ('confidence', 'CERTAIN'),
            ('kind', 'REVIEW'),
            ('kind', 'attribution'),
        ):
            record = opinion()
            record[field] = value
            with self.subTest(field=field, value=value):
                self.assertInvalidRecord(record)

    def test_dependencies_must_not_be_empty(self):
        record = opinion()
        record['dependencies'] = []
        self.assertInvalidRecord(record)

    def test_dependencies_are_unique_id_and_digest_pairs(self):
        record = opinion()
        record['dependencies'] = (
            record['dependencies'] + copy.deepcopy(record['dependencies']))
        self.assertInvalidRecord(record)

    def test_dependency_shape_is_closed(self):
        for bad in (
            {'id': 'finding-version-1'},
            {'sha256': DIGEST_A},
            {'id': '', 'sha256': DIGEST_A},
            {'id': 'finding-version-1', 'sha256': 'A' * 64},
            {'id': 'finding-version-1', 'sha256': DIGEST_A[:63]},
            {'id': 'finding-version-1', 'sha256': 'sha256:' + DIGEST_A},
            {'id': 'finding-version-1', 'sha256': DIGEST_A, 'kind': 'LOCAL'},
        ):
            record = opinion()
            record['dependencies'] = [bad]
            with self.subTest(dependency=bad):
                self.assertInvalidRecord(record)

    def test_unknown_top_level_fields_are_rejected_in_every_branch(self):
        for record in valid_records():
            record['unexpected_field'] = 'not part of the contract'
            with self.subTest(kind=record['kind']):
                self.assertInvalidRecord(record)

    def test_unknown_state_fields_are_rejected_in_every_branch(self):
        for record in valid_records():
            for field in ('state', 'status', 'review_state'):
                candidate = copy.deepcopy(record)
                candidate[field] = 'AGREED'
                with self.subTest(kind=record['kind'], field=field):
                    self.assertInvalidRecord(candidate)

    def test_branch_only_fields_do_not_cross_kinds(self):
        cases = {
            'EXECUTOR': {'opinions': [{'id': 'ATT-1', 'sha256': DIGEST_A}],
                         'disagreement': {'fields': ['owner']}},
            'BLIND': {'public_difference': 'not an opinion field'},
            'COMPARISON': {'owner': 'TARGET', 'confidence': 'HIGH',
                           'private_reason': 'private',
                           'public_basis': 'basis'},
            'ADJUDICATION': {'owner': 'TARGET', 'confidence': 'HIGH',
                             'private_reason': 'private'},
        }
        for kind, extra in cases.items():
            record = ({
                'EXECUTOR': lambda: opinion('EXECUTOR'),
                'BLIND': lambda: opinion('BLIND'),
                'COMPARISON': comparison,
                'ADJUDICATION': adjudication,
            }[kind]())
            record.update(extra)
            with self.subTest(kind=kind):
                self.assertInvalidRecord(record)

    def test_comparison_references_exactly_two_distinct_opinions(self):
        record = comparison()
        del record['opinions']
        self.assertInvalidRecord(record)
        record = comparison()
        record['opinions'] = record['opinions'][:1]
        self.assertInvalidRecord(record)
        record = comparison()
        record['opinions'].append(
            {'id': 'ATT-THIRD', 'sha256': DIGEST_A})
        self.assertInvalidRecord(record)
        record = comparison()
        record['opinions'][1] = copy.deepcopy(record['opinions'][0])
        self.assertInvalidRecord(record)
        record = comparison()
        del record['opinions'][0]['sha256']
        self.assertInvalidRecord(record)
        record = comparison()
        record['opinions'][0]['unexpected'] = 'field'
        self.assertInvalidRecord(record)

    def test_comparison_requires_structured_disagreement(self):
        record = comparison()
        del record['disagreement']
        self.assertInvalidRecord(record)
        record = comparison()
        record['disagreement'] = {}
        self.assertInvalidRecord(record)
        record = comparison()
        record['disagreement'] = {'fields': ['owner', 'unknown']}
        self.assertInvalidRecord(record)
        record = comparison()
        record['disagreement'] = {'fields': ['owner', 'owner']}
        self.assertInvalidRecord(record)
        record = comparison()
        record['disagreement'] = {'fields': ['owner'], 'state': 'AGREED'}
        self.assertInvalidRecord(record)

    def test_comparison_accepts_an_empty_disagreement_set(self):
        record = comparison()
        record['disagreement'] = {'fields': []}
        del record['public_difference']
        self.assertValidRecord(record)

    def test_public_difference_is_optional_but_must_be_present_when_used(self):
        record = comparison()
        del record['public_difference']
        self.assertValidRecord(record)
        record = comparison()
        record['public_difference'] = ''
        self.assertInvalidRecord(record)


if __name__ == '__main__':
    unittest.main()

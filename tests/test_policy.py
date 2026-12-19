"""Tests for review budgets and gate inputs (first slice: stop + config)."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import policy
from policy import (
    ALLOW,
    BLOCKED,
    ENVIRONMENT_EXISTING_ISOLATED,
    ENVIRONMENT_HOST,
    ENVIRONMENT_SPECIFIED_ISOLATED,
    ENVIRONMENT_UNKNOWN,
    EXISTING_ISOLATION_VERIFIED,
    HOST_AUTHORIZATION_REQUIRED,
    HOST_AUTHORIZED,
    INVALID_MODE,
    INVALID_REQUEST,
    ISOLATION_UNVERIFIED,
    MODE_AUTO,
    MODE_INTERACTIVE,
    NEED_AUTHORIZATION,
    NO_TEST_AVAILABLE,
    NO_TEST_ENTRY,
    SERVICE_UNAVAILABLE,
    STAGNATION,
    TASK_LIMIT,
    TOTAL_LIMIT,
    UNKNOWN_ENVIRONMENT,
    USER_CONFIRMATION_REQUIRED,
    USER_SPECIFIED_ISOLATED,
    BudgetLedger,
    can_retry,
    execution_gate,
    load_config,
    retry_limit,
    stop,
)


def valid_config():
    """Return a freshly built valid configuration matching the design."""
    return {
        'version': 1,
        'budgets': {
            'min_duration': 300,
            'coverage_stagnation': 600,
            'max_duration': 1800,
            'max_total_duration': 7200,
        },
        'retries': {
            'parse': 2,
            'agent': 2,
            'schema': 2,
            'build': 2,
            'execution': 1,
            'judge_rounds': 2,
        },
    }


class StopTests(unittest.TestCase):
    def test_contract(self):
        self.assertIsNone(stop(300, 300, None))
        self.assertEqual(stop(600, 600, 600), 'STAGNATION')
        self.assertEqual(stop(5, 7200, None), 'TOTAL_LIMIT')

    def test_task_limit_boundary_uses_elapsed(self):
        self.assertIsNone(stop(1799.999, 100, None))
        self.assertEqual(stop(1800, 100, None), TASK_LIMIT)
        self.assertEqual(stop(1801, 100, None), TASK_LIMIT)

    def test_total_limit_takes_priority_over_task_limit_and_stagnation(self):
        self.assertEqual(stop(1800, 7200, 600), TOTAL_LIMIT)
        self.assertEqual(stop(9999, 7200, 9999), TOTAL_LIMIT)
        self.assertEqual(stop(5, 7201, None), TOTAL_LIMIT)

    def test_task_limit_takes_priority_over_stagnation(self):
        self.assertEqual(stop(1800, 100, 600), TASK_LIMIT)
        self.assertEqual(stop(1800, 100, 600), 'TASK_LIMIT')

    def test_stagnation_requires_minimum_elapsed_and_known_idle(self):
        self.assertEqual(stop(300, 100, 600), STAGNATION)
        self.assertEqual(stop(600, 600, 600), STAGNATION)
        self.assertIsNone(stop(299.999, 100, 600))
        self.assertIsNone(stop(600, 600, 599.999))
        self.assertIsNone(stop(600, 600, None))

    def test_no_coverage_data_never_triggers_stagnation(self):
        for elapsed in (0, 1, 300, 600, 1200, 1799):
            with self.subTest(elapsed=elapsed):
                self.assertIsNone(stop(elapsed, 100, None))

    def test_zero_durations_are_valid(self):
        self.assertIsNone(stop(0, 0, None))
        self.assertIsNone(stop(0, 0, 600))

    def test_non_numeric_or_boolean_arguments_are_rejected(self):
        bad_values = (-1, -0.001, float('nan'), float('inf'),
                      float('-inf'), True, False, '300', None, [300])
        for bad in bad_values:
            with self.subTest(position='elapsed', value=repr(bad)):
                with self.assertRaises(ValueError):
                    stop(bad, 0, None)
            with self.subTest(position='total', value=repr(bad)):
                with self.assertRaises(ValueError):
                    stop(0, bad, None)
            if bad is None:
                continue  # idle=None is the valid "no coverage data" sentinel
            with self.subTest(position='idle', value=repr(bad)):
                with self.assertRaises(ValueError):
                    stop(0, 0, bad)

    def test_unsafe_number_magnitudes_are_rejected_as_value_error(self):
        for value in (1e308, sys.float_info.max, 10 ** 400):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    stop(value, 0, None)
                with self.assertRaises(ValueError):
                    stop(0, value, None)
                with self.assertRaises(ValueError):
                    stop(0, 0, value)
                with self.assertRaises(ValueError):
                    stop(0, 0, None, budgets={
                        'min_duration': 300,
                        'coverage_stagnation': 600,
                        'max_duration': 1800,
                        'max_total_duration': value,
                    })

    def test_custom_budgets_are_validated_and_used(self):
        budgets = {
            'min_duration': 10,
            'coverage_stagnation': 20,
            'max_duration': 30,
            'max_total_duration': 40,
        }
        self.assertIsNone(stop(9, 39, 20, budgets=budgets))
        self.assertEqual(stop(10, 39, 20, budgets=budgets), STAGNATION)
        self.assertEqual(stop(30, 39, None, budgets=budgets), TASK_LIMIT)
        self.assertEqual(stop(0, 40, None, budgets=budgets), TOTAL_LIMIT)
        with self.assertRaises(ValueError):
            stop(0, 0, None, budgets={'min_duration': 1})
        with self.assertRaises(ValueError):
            stop(0, 0, None, budgets={'min_duration': 31, 'coverage_stagnation': 0,
                                      'max_duration': 30, 'max_total_duration': 40})

    def test_defaults_are_loaded_from_yaml(self):
        config = load_config()
        budgets = config['budgets']
        self.assertEqual(budgets['min_duration'], 300)
        self.assertEqual(budgets['coverage_stagnation'], 600)
        self.assertEqual(budgets['max_duration'], 1800)
        self.assertEqual(budgets['max_total_duration'], 7200)
        self.assertEqual(stop(budgets['min_duration'], 1,
                              budgets['coverage_stagnation']), STAGNATION)
        self.assertEqual(stop(budgets['max_duration'], 1, None), TASK_LIMIT)
        self.assertEqual(stop(1, budgets['max_total_duration'], None), TOTAL_LIMIT)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write_config(self, value, name='config.yaml'):
        path = self.root / name
        path.write_text(yaml.safe_dump(value, sort_keys=False), encoding='utf-8')
        return path

    def test_default_config_matches_design_and_returns_fresh_copy(self):
        config = load_config()
        self.assertEqual(config, valid_config())
        config['budgets']['max_duration'] = 1
        config['retries']['execution'] = 99
        self.assertEqual(load_config(), valid_config())

    def test_explicit_default_path_loads_and_validates(self):
        config = load_config(policy.DEFAULT_CONFIG_PATH)
        self.assertEqual(config, valid_config())

    def test_custom_valid_config_loads_from_path(self):
        custom = valid_config()
        custom['budgets'] = {
            'min_duration': 10, 'coverage_stagnation': 5,
            'max_duration': 30, 'max_total_duration': 40,
        }
        custom['retries']['execution'] = 0
        custom['retries']['judge_rounds'] = 3
        path = self.write_config(custom)
        self.assertEqual(load_config(path), custom)
        self.assertEqual(load_config(str(path)), custom)

    def test_default_path_is_used_by_stop_and_ledger(self):
        custom = valid_config()
        custom['budgets'] = {
            'min_duration': 10, 'coverage_stagnation': 20,
            'max_duration': 30, 'max_total_duration': 40,
        }
        path = self.write_config(custom)
        with mock.patch.object(policy, 'DEFAULT_CONFIG_PATH', path):
            self.assertIsNone(stop(9, 39, 20))
            self.assertEqual(stop(10, 39, 20), STAGNATION)
            self.assertEqual(stop(30, 39, None), TASK_LIMIT)
            self.assertEqual(stop(0, 40, None), TOTAL_LIMIT)
            self.assertEqual(BudgetLedger().budgets, custom['budgets'])

    def test_validate_config_returns_independent_copy(self):
        source = valid_config()
        snapshot = copy.deepcopy(source)
        validated = policy.validate_config(source)
        self.assertEqual(validated, source)
        self.assertEqual(source, snapshot)
        validated['budgets']['min_duration'] = 0
        self.assertEqual(source, snapshot)
        self.assertEqual(load_config(), snapshot)

    def test_unknown_or_missing_keys_are_rejected(self):
        candidate_mutations = []

        for top_key in ('version', 'budgets', 'retries'):
            value = valid_config()
            del value[top_key]
            candidate_mutations.append(value)
        for top_key in ('commands', 'authorization', 'extra'):
            value = valid_config()
            value[top_key] = {'anything': True}
            candidate_mutations.append(value)
        for key in ('min_duration', 'coverage_stagnation',
                    'max_duration', 'max_total_duration'):
            value = valid_config()
            del value['budgets'][key]
            candidate_mutations.append(value)
        value = valid_config()
        value['budgets']['parallelism'] = 4
        candidate_mutations.append(value)
        for key in ('parse', 'agent', 'schema', 'build', 'execution',
                    'judge_rounds'):
            value = valid_config()
            del value['retries'][key]
            candidate_mutations.append(value)
        value = valid_config()
        value['retries']['retry_forever'] = 1
        candidate_mutations.append(value)

        for index, candidate in enumerate(candidate_mutations):
            with self.subTest(index=index):
                path = self.write_config(candidate, f'bad-{index}.yaml')
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_non_mapping_config_sections_are_rejected(self):
        candidates = [
            ('list', [valid_config()]),
            ('none', None),
            ('string', 'version: 1'),
        ]
        budgets_list = valid_config()
        budgets_list['budgets'] = [300, 600, 1800, 7200]
        candidates.append(('budgets-list', budgets_list))
        retries_list = valid_config()
        retries_list['retries'] = [2, 2, 2, 2, 1, 2]
        candidates.append(('retries-list', retries_list))
        for name, candidate in candidates:
            with self.subTest(name=name):
                path = self.write_config(candidate, f'{name}.yaml')
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_invalid_version_is_rejected(self):
        for version in (0, 2, True, '1', None, 1.0):
            candidate = valid_config()
            candidate['version'] = version
            with self.subTest(version=repr(version)):
                path = self.write_config(candidate, 'version.yaml')
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_invalid_budget_values_are_rejected(self):
        bad_values = (-1, -0.001, True, False, '300', None,
                      float('nan'), float('inf'), float('-inf'))
        for field in ('min_duration', 'coverage_stagnation',
                      'max_duration', 'max_total_duration'):
            for bad in bad_values:
                candidate = valid_config()
                candidate['budgets'][field] = bad
                with self.subTest(field=field, value=repr(bad)):
                    path = self.write_config(candidate, 'budget.yaml')
                    with self.assertRaises(ValueError):
                        load_config(path)

    def test_invalid_retry_values_are_rejected(self):
        bad_values = (-1, 1.5, '2', True, False, None,
                      float('nan'), float('inf'), 10 ** 400)
        for field in ('parse', 'agent', 'schema', 'build', 'execution',
                      'judge_rounds'):
            for bad in bad_values:
                candidate = valid_config()
                candidate['retries'][field] = bad
                with self.subTest(field=field, value=repr(bad)):
                    path = self.write_config(candidate, 'retry.yaml')
                    with self.assertRaises(ValueError):
                        load_config(path)

    def test_contradictory_bounds_are_rejected(self):
        cases = [
            {'min_duration': 1801},                    # min > max
            {'max_duration': 7201},                    # max > total
            {'max_total_duration': 1700},              # total < max
            {'coverage_stagnation': 1801},             # stagnation > max
            {'min_duration': 100, 'max_duration': 50},  # min > max
        ]
        for changes in cases:
            candidate = valid_config()
            candidate['budgets'].update(changes)
            with self.subTest(changes=changes):
                path = self.write_config(candidate, 'bounds.yaml')
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_boundary_and_zero_budgets_are_allowed(self):
        for budgets in (
                {'min_duration': 300, 'coverage_stagnation': 1800,
                 'max_duration': 1800, 'max_total_duration': 1800},
                {'min_duration': 0, 'coverage_stagnation': 0,
                 'max_duration': 0, 'max_total_duration': 0},
                {'min_duration': 300, 'coverage_stagnation': 100,
                 'max_duration': 1800, 'max_total_duration': 1800}):
            candidate = valid_config()
            candidate['budgets'] = budgets
            with self.subTest(budgets=budgets):
                path = self.write_config(candidate, 'allowed.yaml')
                self.assertEqual(load_config(path)['budgets'], budgets)

    def test_arbitrary_yaml_object_tags_are_rejected_without_execution(self):
        marker = self.root / 'must-not-exist'
        text = (
            'version: 1\n'
            'budgets: !!python/object/apply:os.system '
            '["/usr/bin/touch ' + str(marker) + '"]\n'
            'retries: {}\n'
        )
        path = self.root / 'tagged.yaml'
        path.write_text(text, encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)
        self.assertFalse(marker.exists())

    def test_malformed_yaml_is_rejected(self):
        path = self.root / 'broken.yaml'
        path.write_text('version: 1\nbudgets: [300, 600\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)

    def test_duplicate_mapping_keys_are_rejected_at_every_level(self):
        base = yaml.safe_dump(valid_config(), sort_keys=False)
        variants = {
            'version': base.replace(
                'version: 1\n', 'version: 1\nversion: 1\n', 1),
            'budgets': base.replace(
                '  max_duration: 1800\n',
                '  max_duration: 1800\n  max_duration: 1800\n', 1),
            'retries': base.replace(
                '  execution: 1\n',
                '  execution: 1\n  execution: 1\n', 1),
            'equivalent-value': base.replace(
                '  max_duration: 1800\n',
                '  max_duration: 1800\n  max_duration: 1800.0\n', 1),
        }
        for name, text in variants.items():
            with self.subTest(location=name):
                self.assertNotEqual(text, base)
                path = self.root / f'duplicate-{name}.yaml'
                path.write_text(text, encoding='utf-8')
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_yaml_merge_keys_are_rejected(self):
        text = (
            'version: 1\n'
            'budgets:\n'
            '  min_duration: 300\n'
            '  coverage_stagnation: 600\n'
            '  max_duration: 1800\n'
            '  max_total_duration: 7200\n'
            'retries:\n'
            '  <<: {parse: 2, agent: 2, schema: 2, build: 2, '
            'execution: 1, judge_rounds: 2}\n'
        )
        path = self.root / 'merge.yaml'
        path.write_text(text, encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)

    def test_deeply_nested_yaml_is_a_value_error(self):
        text = (
            'version: 1\n'
            'budgets: ' + '[' * 2000 + ']' * 2000 + '\n'
            'retries: {}\n'
        )
        path = self.root / 'deep.yaml'
        path.write_text(text, encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)

    def test_oversized_yaml_config_is_a_value_error(self):
        path = self.root / 'oversized.yaml'
        path.write_text('#' + 'x' * 1_100_000 + '\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)


class FakeClock:
    """Deterministic clock: tests advance it, nothing sleeps."""

    def __init__(self):
        self.elapsed = 0
        self.idle = 0

    def advance(self, seconds, *, new_coverage=False):
        self.elapsed += seconds
        if new_coverage:
            self.idle = 0
        else:
            self.idle += seconds
        return self.elapsed, self.idle


class BudgetLedgerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_contract(self):
        ledger = BudgetLedger()
        self.assertEqual(ledger.total, 0)
        self.assertEqual(ledger.remaining, 7200)
        self.assertIsNone(ledger.evaluate(300, None))
        self.assertEqual(ledger.charge('record-1', 1200), 1200)
        self.assertEqual(ledger.total, 1200)
        self.assertEqual(ledger.remaining, 6000)
        self.assertEqual(ledger.charges, {'record-1': 1200})
        self.assertEqual(ledger.evaluate(600, 600), STAGNATION)
        self.assertEqual(ledger.evaluate(1800, None), TASK_LIMIT)

    def test_shared_record_is_charged_once_and_duplicates_are_idempotent(self):
        ledger = BudgetLedger()
        self.assertEqual(ledger.charge('shared-record', 1200), 1200)
        self.assertEqual(ledger.charge('other-record', 1300), 2500)
        self.assertEqual(ledger.charge('shared-record', 1200), 2500)
        self.assertEqual(ledger.total, 2500)
        self.assertEqual(ledger.charges, {'shared-record': 1200,
                                          'other-record': 1300})
        self.assertEqual(ledger.charge('shared-record', 1200.0), 2500)

    def test_a_charged_record_cannot_be_changed_or_credited_back(self):
        ledger = BudgetLedger()
        ledger.charge('record-1', 100)
        for duration in (0, 99.999, 101, 1000):
            with self.subTest(duration=duration):
                with self.assertRaises(ValueError):
                    ledger.charge('record-1', duration)
                self.assertEqual(ledger.total, 100)
                self.assertEqual(ledger.charges, {'record-1': 100})
        self.assertEqual(ledger.charge('record-2', 100), 200)
        self.assertEqual(ledger.total, 200)

    def test_partial_interval_and_retry_records_are_each_charged_once(self):
        ledger = BudgetLedger()
        self.assertEqual(ledger.charge('attempt-1-partial', 400), 400)
        self.assertEqual(ledger.charge('attempt-2-retry', 250), 650)
        self.assertEqual(ledger.charge('attempt-1-partial', 400), 650)
        self.assertEqual(ledger.charge('attempt-2-retry', 250), 650)
        self.assertEqual(ledger.charges, {
            'attempt-1-partial': 400, 'attempt-2-retry': 250})
        self.assertEqual(ledger.total, 650)

    def test_invalid_record_ids_and_durations_are_rejected_atomically(self):
        ledger = BudgetLedger()
        for bad_id in (None, 123, True, '', '   ', ' padded', 'padded ',
                       'line\nbreak', 'tab\there'):
            with self.subTest(record_id=repr(bad_id)):
                with self.assertRaises(ValueError):
                    ledger.charge(bad_id, 10)
        for bad_duration in (-1, -0.5, True, False, '10', None,
                             float('nan'), float('inf'), float('-inf'), [10]):
            with self.subTest(duration=repr(bad_duration)):
                with self.assertRaises(ValueError):
                    ledger.charge('valid-record', bad_duration)
        self.assertEqual(ledger.total, 0)
        self.assertEqual(ledger.charges, {})
        self.assertEqual(ledger.remaining, 7200)
        self.assertEqual(ledger.charge('zero-record', 0), 0)
        self.assertEqual(ledger.charges, {'zero-record': 0})

    def test_total_limit_is_cumulative_across_tasks_retries_and_restore(self):
        ledger = BudgetLedger()
        accumulated = 0
        # Each task is far below the 30 minute task limit, but together they
        # exhaust the two hour run budget: five completed tasks = 6500s.
        for index in range(5):
            ledger.charge(f'task-{index}', 1300)
            accumulated += 1300
            self.assertEqual(ledger.total, accumulated)
            self.assertIsNone(ledger.evaluate(1300, None))
            # A new task starts with elapsed reset to zero; the total stays.
            self.assertIsNone(ledger.evaluate(0, None))
        self.assertEqual(ledger.total, 6500)
        self.assertIsNone(ledger.evaluate(1300, None))
        # A retry uses a new record ID and is charged on top of the total.
        ledger.charge('task-0-retry-1', 1300)
        self.assertEqual(ledger.total, 7800)
        self.assertEqual(ledger.evaluate(10, None), TOTAL_LIMIT)
        self.assertEqual(ledger.evaluate(10, 10), TOTAL_LIMIT)
        self.assertEqual(ledger.remaining, 0)
        # Exhaustion is sticky through a JSON round trip and a fresh ledger.
        restored = BudgetLedger.from_snapshot(
            json.loads(json.dumps(ledger.snapshot())))
        self.assertEqual(restored.total, 7800)
        self.assertEqual(restored.evaluate(10, None), TOTAL_LIMIT)
        restored.charge('task-6', 5)
        self.assertEqual(restored.total, 7805)
        self.assertEqual(ledger.total, 7800)  # the original is independent

    def test_fake_clock_evaluation_uses_caller_supplied_elapsed_and_idle(self):
        ledger = BudgetLedger()
        ledger.charge('attempt-1', 1700)
        clock = FakeClock()
        elapsed, idle = clock.advance(200)
        self.assertIsNone(ledger.evaluate(elapsed, idle))
        elapsed, idle = clock.advance(100, new_coverage=True)
        self.assertIsNone(ledger.evaluate(elapsed, idle))
        elapsed, idle = clock.advance(600)
        self.assertEqual(ledger.evaluate(elapsed, idle), STAGNATION)
        self.assertEqual(ledger.remaining, 5500)
        # Unknown coverage (idle=None) never triggers an early stop.
        self.assertIsNone(ledger.evaluate(1700, None))
        self.assertEqual(ledger.evaluate(1800, None), TASK_LIMIT)

    def test_snapshot_is_json_compatible_and_round_trips(self):
        ledger = BudgetLedger()
        ledger.charge('record-1', 1200)
        ledger.charge('record-2', 1200.5)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot, {
            'version': 1,
            'budgets': load_config()['budgets'],
            'charges': {'record-1': 1200, 'record-2': 1200.5},
        })
        self.assertEqual(json.loads(json.dumps(snapshot)), snapshot)

        restored = BudgetLedger.from_snapshot(
            json.loads(json.dumps(snapshot)))
        self.assertIsInstance(restored, BudgetLedger)
        self.assertEqual(restored.total, 2400.5)
        self.assertEqual(restored.charges, ledger.charges)
        self.assertEqual(restored.budgets, ledger.budgets)
        self.assertEqual(restored.charge('record-1', 1200), 2400.5)
        self.assertEqual(restored.evaluate(600, 600), STAGNATION)

        # The snapshot and the restored ledger are independent copies.
        snapshot['charges']['record-1'] = 0
        snapshot['budgets']['max_duration'] = 0
        self.assertEqual(ledger.total, 2400.5)
        self.assertEqual(restored.total, 2400.5)
        self.assertEqual(restored.budgets['max_duration'], 1800)
        self.assertIsNot(restored.budgets, snapshot['budgets'])

    def test_restore_accepts_forward_snapshot_and_is_idempotent(self):
        ledger = BudgetLedger()
        ledger.charge('old-record', 100)
        ledger.charge('shared-record', 200)
        snapshot = ledger.snapshot()
        snapshot['charges']['new-record'] = 500
        self.assertIs(ledger.restore(snapshot), ledger)
        self.assertEqual(ledger.total, 800)
        self.assertEqual(ledger.charges, {
            'old-record': 100, 'shared-record': 200, 'new-record': 500})
        self.assertIs(ledger.restore(ledger.snapshot()), ledger)
        self.assertEqual(ledger.total, 800)
        self.assertEqual(ledger.charges, {
            'old-record': 100, 'shared-record': 200, 'new-record': 500})
        self.assertEqual(ledger.charge('new-record', 500), 800)
        self.assertEqual(ledger.charge('retry-record', 10), 810)

    def test_restore_rejects_stale_or_rewritten_snapshots_without_mutating(self):
        ledger = BudgetLedger()
        ledger.charge('record-1', 100)
        previous = ledger.snapshot()
        ledger.charge('record-2', 200)
        current = ledger.snapshot()

        missing_latest = copy.deepcopy(previous)
        missing_prior = copy.deepcopy(current)
        del missing_prior['charges']['record-1']
        edited_duration = copy.deepcopy(current)
        edited_duration['charges']['record-2'] = 199.999
        empty_charges = copy.deepcopy(current)
        empty_charges['charges'] = {}
        lowered_budget = copy.deepcopy(current)
        lowered_budget['budgets']['max_total_duration'] = 7000
        raised_budget = copy.deepcopy(current)
        raised_budget['budgets']['max_total_duration'] = 8000
        forward_with_lowered_budget = copy.deepcopy(current)
        forward_with_lowered_budget['charges']['new-record'] = 5
        forward_with_lowered_budget['budgets']['max_duration'] = 1700

        for name, snapshot in (
                ('previous', missing_latest),
                ('missing-prior', missing_prior),
                ('edited-duration', edited_duration),
                ('empty-charges', empty_charges),
                ('lowered-budget', lowered_budget),
                ('raised-budget', raised_budget),
                ('forward-lowered-budget', forward_with_lowered_budget)):
            with self.subTest(snapshot=name):
                with self.assertRaises(ValueError):
                    ledger.restore(snapshot)
                self.assertEqual(ledger.snapshot(), current)
                self.assertEqual(ledger.total, 300)

    def test_restore_adopts_snapshot_into_ledger_without_charges(self):
        budgets = {'min_duration': 1, 'coverage_stagnation': 2,
                   'max_duration': 5, 'max_total_duration': 6}
        source = BudgetLedger(budgets=budgets)
        source.charge('record-1', 3)
        source.charge('record-2', 1)
        ledger = BudgetLedger()
        self.assertIs(ledger.restore(source.snapshot()), ledger)
        self.assertEqual(ledger.budgets, budgets)
        self.assertEqual(ledger.charges, {'record-1': 3, 'record-2': 1})
        self.assertEqual(ledger.total, 4)

        empty_snapshot = BudgetLedger().snapshot()
        empty_snapshot['budgets'] = budgets
        empty_ledger = BudgetLedger()
        empty_ledger.restore(empty_snapshot)
        self.assertEqual(empty_ledger.budgets, budgets)
        self.assertEqual(empty_ledger.charges, {})
        self.assertIs(empty_ledger.restore(empty_snapshot), empty_ledger)

    def test_zero_duration_charge_is_accounting_history(self):
        ledger = BudgetLedger()
        ledger.charge('zero-record', 0)
        snapshot = ledger.snapshot()
        snapshot['budgets']['max_total_duration'] = 8000
        with self.assertRaises(ValueError):
            ledger.restore(snapshot)
        self.assertEqual(ledger.budgets['max_total_duration'], 7200)

    def test_unsafe_charge_magnitudes_leave_the_ledger_unchanged(self):
        ledger = BudgetLedger()
        ledger.charge('kept-record', 10)
        before = ledger.snapshot()
        for attempt in range(2):
            with self.subTest(attempt=attempt):
                with self.assertRaises(ValueError):
                    ledger.charge('huge-record', 1e308)
                self.assertEqual(ledger.snapshot(), before)
        for value in (1e308, sys.float_info.max, 10 ** 400):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    ledger.charge('huge-record', value)
                self.assertEqual(ledger.snapshot(), before)

    def test_charge_rejects_non_finite_prospective_total_atomically(self):
        half = sys.float_info.max / 2
        ledger = BudgetLedger()
        self.assertEqual(ledger.charge('first', half), half)
        self.assertEqual(ledger.charge('second', half), sys.float_info.max)
        before = ledger.snapshot()
        with self.assertRaises(ValueError):
            ledger.charge('third', half)
        self.assertEqual(ledger.snapshot(), before)
        self.assertEqual(ledger.total, sys.float_info.max)

    def test_restore_rejects_non_finite_prospective_total_atomically(self):
        half = sys.float_info.max / 2
        ledger = BudgetLedger()
        ledger.charge('first', half)
        ledger.charge('second', half)
        before = ledger.snapshot()
        snapshot = copy.deepcopy(before)
        snapshot['charges']['third'] = half
        with self.assertRaises(ValueError):
            ledger.restore(snapshot)
        self.assertEqual(ledger.snapshot(), before)
        with self.assertRaises(ValueError):
            BudgetLedger.from_snapshot(snapshot)

    def test_malformed_snapshots_are_rejected_without_changing_the_ledger(self):
        ledger = BudgetLedger()
        before = ledger.snapshot()
        source = BudgetLedger()
        source.charge('record-1', 500)
        good = source.snapshot()

        bad_snapshots = [None, [], 'snapshot']
        snapshot = copy.deepcopy(good)
        snapshot['version'] = 2
        bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        snapshot['version'] = True
        bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        del snapshot['charges']
        bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        snapshot['total'] = 500
        bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        snapshot['charges'] = []
        bad_snapshots.append(snapshot)
        for bad_charge in (-1, True, False, '10', None, float('nan'),
                           float('inf'), 1e308, sys.float_info.max,
                           10 ** 400):
            snapshot = copy.deepcopy(good)
            snapshot['charges']['record-1'] = bad_charge
            bad_snapshots.append(snapshot)
        for bad_id in ('', ' padded', 5):
            snapshot = copy.deepcopy(good)
            snapshot['charges'] = {bad_id: 10}
            bad_snapshots.append(snapshot)
        for bad_budget in (-1, True, '300', None, float('nan'),
                           float('inf'), 1e308, 10 ** 400):
            snapshot = copy.deepcopy(good)
            snapshot['budgets']['max_duration'] = bad_budget
            bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        snapshot['budgets']['min_duration'] = 1801
        bad_snapshots.append(snapshot)
        snapshot = copy.deepcopy(good)
        snapshot['budgets']['extra'] = 1
        bad_snapshots.append(snapshot)

        for index, bad in enumerate(bad_snapshots):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    BudgetLedger.from_snapshot(bad)
                with self.assertRaises(ValueError):
                    ledger.restore(bad)
                self.assertEqual(ledger.snapshot(), before)

    def test_custom_budgets_and_config_are_used_and_restored(self):
        budgets = {'min_duration': 1, 'coverage_stagnation': 2,
                   'max_duration': 5, 'max_total_duration': 6}
        ledger = BudgetLedger(budgets)
        self.assertEqual(ledger.budgets, budgets)
        self.assertIsNone(ledger.evaluate(1, 1))
        self.assertEqual(ledger.evaluate(1, 2), STAGNATION)
        self.assertEqual(ledger.evaluate(5, None), TASK_LIMIT)
        ledger.charge('attempt', 5)
        self.assertIsNone(ledger.evaluate(0, None))
        ledger.charge('attempt-retry', 1)
        self.assertEqual(ledger.evaluate(0, None), TOTAL_LIMIT)

        config = load_config()
        config['budgets'] = budgets
        from_config = BudgetLedger(config=config)
        self.assertEqual(from_config.budgets, budgets)
        with self.assertRaises(ValueError):
            BudgetLedger(budgets, config=config)
        with self.assertRaises(ValueError):
            BudgetLedger(budgets={'min_duration': 1})
        with self.assertRaises(ValueError):
            BudgetLedger(config={'version': 1})

        restored = BudgetLedger()
        restored.restore(ledger.snapshot())
        self.assertEqual(restored.budgets, budgets)
        self.assertEqual(restored.evaluate(0, None), TOTAL_LIMIT)

    def test_save_and_load_preserve_total_without_resetting(self):
        path = self.root / 'nested' / 'budget.json'
        ledger = BudgetLedger()
        ledger.charge('task-1', 1250)
        ledger.charge('task-2', 1300)
        ledger.save(path)
        self.assertEqual(json.loads(path.read_text(encoding='utf-8')),
                         ledger.snapshot())

        loaded = BudgetLedger.load(path)
        self.assertEqual(loaded.total, 2550)
        self.assertEqual(loaded.charges, ledger.charges)
        self.assertEqual(loaded.budgets, ledger.budgets)
        self.assertEqual(loaded.charge('task-1', 1250), 2550)
        loaded.charge('task-3', 1300)
        self.assertEqual(loaded.total, 3850)
        loaded.save(path)
        reloaded = BudgetLedger.load(path)
        self.assertEqual(reloaded.total, 3850)
        self.assertIsNone(reloaded.evaluate(1300, None))

        broken = self.root / 'broken.json'
        broken.write_text('{"version": 1}', encoding='utf-8')
        with self.assertRaises(ValueError):
            BudgetLedger.load(broken)


def gate_request(**overrides):
    request = {
        'mode': MODE_AUTO,
        'environment': ENVIRONMENT_SPECIFIED_ISOLATED,
        'authorized': False,
        'isolation_verified': True,
        'test_available': True,
        'service_required': False,
        'service_available': None,
    }
    request.update(overrides)
    return request


class ExecutionGateTests(unittest.TestCase):
    def assertGate(self, request, decision, reason):
        self.assertEqual(execution_gate(request),
                         {'decision': decision, 'reason': reason})

    def test_specified_verified_isolated_is_allowed_in_auto_mode(self):
        self.assertGate(gate_request(), ALLOW, USER_SPECIFIED_ISOLATED)

    def test_existing_isolation_requires_verified_capability(self):
        self.assertGate(
            gate_request(environment=ENVIRONMENT_EXISTING_ISOLATED),
            ALLOW, EXISTING_ISOLATION_VERIFIED)
        self.assertGate(
            gate_request(environment=ENVIRONMENT_EXISTING_ISOLATED,
                         isolation_verified=False),
            BLOCKED, ISOLATION_UNVERIFIED)

    def test_specified_isolation_without_capability_evidence_is_blocked(self):
        for environment in (ENVIRONMENT_SPECIFIED_ISOLATED,
                            ENVIRONMENT_EXISTING_ISOLATED):
            with self.subTest(environment=environment):
                self.assertGate(gate_request(environment=environment,
                                             isolation_verified=False),
                                BLOCKED, ISOLATION_UNVERIFIED)
                request = gate_request(environment=environment)
                del request['isolation_verified']
                self.assertGate(request, BLOCKED, ISOLATION_UNVERIFIED)
                self.assertGate(gate_request(environment=environment,
                                             isolation_verified=None),
                                BLOCKED, INVALID_REQUEST)

    def test_host_requires_explicit_authorization_in_every_mode(self):
        for mode in (MODE_AUTO, MODE_INTERACTIVE):
            with self.subTest(mode=mode):
                self.assertGate(
                    gate_request(mode=mode, environment=ENVIRONMENT_HOST,
                                 isolation_verified=False),
                    NEED_AUTHORIZATION, HOST_AUTHORIZATION_REQUIRED)
                self.assertGate(
                    gate_request(mode=mode, environment=ENVIRONMENT_HOST,
                                 authorized=True, isolation_verified=False),
                    ALLOW, HOST_AUTHORIZED)

    def test_interactive_isolated_requires_confirmation_auto_does_not(self):
        for environment, allowed_reason in (
                (ENVIRONMENT_SPECIFIED_ISOLATED, USER_SPECIFIED_ISOLATED),
                (ENVIRONMENT_EXISTING_ISOLATED, EXISTING_ISOLATION_VERIFIED)):
            with self.subTest(environment=environment):
                self.assertGate(
                    gate_request(mode=MODE_INTERACTIVE,
                                 environment=environment, authorized=False),
                    NEED_AUTHORIZATION, USER_CONFIRMATION_REQUIRED)
                self.assertGate(
                    gate_request(mode=MODE_INTERACTIVE,
                                 environment=environment, authorized=True),
                    ALLOW, allowed_reason)
                self.assertGate(
                    gate_request(mode=MODE_AUTO, environment=environment,
                                 authorized=False),
                    ALLOW, allowed_reason)

    def test_unknown_environment_state_is_blocked(self):
        for environment in (ENVIRONMENT_UNKNOWN, '', 'container', 'remote',
                            'safe'):
            with self.subTest(environment=repr(environment)):
                self.assertGate(
                    gate_request(environment=environment, authorized=True),
                    BLOCKED, UNKNOWN_ENVIRONMENT)
        request = gate_request(authorized=True)
        del request['environment']
        self.assertGate(request, BLOCKED, UNKNOWN_ENVIRONMENT)
        self.assertGate(gate_request(environment=None, authorized=True),
                        BLOCKED, UNKNOWN_ENVIRONMENT)
        self.assertGate(gate_request(environment=7, authorized=True),
                        BLOCKED, UNKNOWN_ENVIRONMENT)

    def test_no_test_entry_is_no_test_available_even_when_authorized(self):
        self.assertGate(
            gate_request(environment=ENVIRONMENT_HOST, authorized=True,
                         test_available=False),
            NO_TEST_AVAILABLE, NO_TEST_ENTRY)
        self.assertGate(
            gate_request(mode=MODE_INTERACTIVE, test_available=False),
            NO_TEST_AVAILABLE, NO_TEST_ENTRY)
        request = gate_request(environment=ENVIRONMENT_HOST, authorized=True)
        del request['test_available']
        self.assertGate(request, NO_TEST_AVAILABLE, NO_TEST_ENTRY)
        self.assertGate(
            gate_request(environment=ENVIRONMENT_HOST, authorized=False,
                         test_available=False),
            NO_TEST_AVAILABLE, NO_TEST_ENTRY)

    def test_missing_required_external_service_is_no_test_available(self):
        for extra in ({'service_available': False}, {'service_available': None},
                      {}):
            request = gate_request(environment=ENVIRONMENT_HOST,
                                   authorized=True, service_required=True,
                                   **extra)
            with self.subTest(service=extra):
                self.assertGate(request, NO_TEST_AVAILABLE,
                                SERVICE_UNAVAILABLE)
        self.assertGate(
            gate_request(service_required=True, service_available=False),
            NO_TEST_AVAILABLE, SERVICE_UNAVAILABLE)
        self.assertGate(
            gate_request(environment=ENVIRONMENT_HOST, authorized=True,
                         service_required=True, service_available=True),
            ALLOW, HOST_AUTHORIZED)
        self.assertGate(
            gate_request(service_required=True, service_available=True),
            ALLOW, USER_SPECIFIED_ISOLATED)
        # An unneeded service flag is irrelevant; a required but missing one
        # is NO_TEST_AVAILABLE rather than an authorization request.
        self.assertGate(
            gate_request(service_required=False, service_available=False),
            ALLOW, USER_SPECIFIED_ISOLATED)
        self.assertGate(
            gate_request(environment=ENVIRONMENT_HOST, authorized=True,
                         service_required=False, service_available=False),
            ALLOW, HOST_AUTHORIZED)

    def test_gate_never_accepts_command_or_report_text_fields(self):
        for extra_key in ('command', 'commands', 'argv', 'shell', 'script',
                          'report_text', 'report', 'install', 'network',
                          'env'):
            request = gate_request(authorized=True)
            request[extra_key] = '/bin/sh -c echo pwned'
            with self.subTest(extra_key=extra_key):
                self.assertGate(request, BLOCKED, INVALID_REQUEST)

    def test_invalid_request_shape_and_modes_fail_closed(self):
        for bad in (None, [], 'request', 7):
            with self.subTest(request=repr(bad)):
                self.assertGate(bad, BLOCKED, INVALID_REQUEST)
        for mode in ('YOLO', '', 'manual', None, 1, ['AUTO']):
            with self.subTest(mode=repr(mode)):
                self.assertGate(gate_request(mode=mode), BLOCKED, INVALID_MODE)
        request = gate_request()
        del request['mode']
        self.assertGate(request, BLOCKED, INVALID_MODE)

    def test_non_boolean_gate_fields_fail_closed(self):
        fields = ('authorized', 'isolation_verified', 'test_available',
                  'service_required', 'service_available')
        for field in fields:
            for value in (1, 0, 'yes', 'true', None, [], {}):
                if field == 'service_available' and value is None:
                    continue  # None is the documented "absent/unknown" value
                request = gate_request()
                request[field] = value
                with self.subTest(field=field, value=repr(value)):
                    self.assertGate(request, BLOCKED, INVALID_REQUEST)

    def test_mode_and_environment_are_normalized_without_mutating_request(self):
        request = gate_request(mode=' auto ', environment=' HOST ',
                               authorized=True)
        snapshot = copy.deepcopy(request)
        self.assertGate(request, ALLOW, HOST_AUTHORIZED)
        self.assertGate(request, ALLOW, HOST_AUTHORIZED)
        self.assertEqual(request, snapshot)
        self.assertGate(gate_request(mode='interactive',
                                     environment='existing_isolated',
                                     authorized=True),
                        ALLOW, EXISTING_ISOLATION_VERIFIED)


class RetryPolicyTests(unittest.TestCase):
    def test_default_limits_match_design(self):
        self.assertEqual(retry_limit('parse'), 2)
        self.assertEqual(retry_limit('agent'), 2)
        self.assertEqual(retry_limit('schema'), 2)
        self.assertEqual(retry_limit('build'), 2)
        self.assertEqual(retry_limit('execution'), 1)
        self.assertEqual(retry_limit('judge'), 2)
        self.assertEqual(load_config()['retries'], {
            'parse': 2, 'agent': 2, 'schema': 2, 'build': 2,
            'execution': 1, 'judge_rounds': 2,
        })

    def test_retry_boundaries_are_exact_for_each_kind(self):
        for kind in ('parse', 'agent', 'schema', 'build'):
            for attempts in (0, 1):
                with self.subTest(kind=kind, attempts=attempts):
                    self.assertTrue(can_retry(kind, attempts, 'first',
                                              'earlier'))
            for attempts in (2, 3):
                with self.subTest(kind=kind, attempts=attempts):
                    self.assertFalse(can_retry(kind, attempts, 'first',
                                               'earlier'))
        self.assertTrue(can_retry('execution', 0, 'first', 'earlier'))
        self.assertFalse(can_retry('execution', 1, 'first', 'earlier'))
        self.assertFalse(can_retry('execution', 2, 'first', 'earlier'))

    def test_judge_rounds_are_total_rounds_not_retries(self):
        self.assertTrue(can_retry('judge', 0, 'first', 'earlier'))
        self.assertTrue(can_retry('judge', 1, 'first', 'earlier'))
        self.assertFalse(can_retry('judge', 2, 'first', 'earlier'))
        self.assertFalse(can_retry('judge', 3, 'first', 'earlier'))

    def test_same_error_twice_without_new_evidence_stops(self):
        for kind in ('parse', 'agent', 'schema', 'build', 'execution',
                     'judge'):
            with self.subTest(kind=kind):
                self.assertFalse(can_retry(kind, 0, 'same error', 'same error'))
                self.assertFalse(can_retry(kind, 1, 'same error',
                                           '  same error  '))
                attempts_with_budget = 0 if kind == 'execution' else 1
                self.assertTrue(can_retry(kind, attempts_with_budget,
                                          'same error', 'same error',
                                          new_evidence=True))

    def test_different_or_missing_previous_error_does_not_stop_retry(self):
        self.assertTrue(can_retry('build', 1, 'new error', 'old error'))
        self.assertTrue(can_retry('build', 1, 'new error', None))
        self.assertTrue(can_retry('build', 1, None, 'old error'))
        self.assertTrue(can_retry('build', 1, None, None))
        self.assertTrue(can_retry('build', 1, '', ''))
        self.assertTrue(can_retry('build', 1, '   ', None))

    def test_new_evidence_never_bypasses_the_retry_limit(self):
        self.assertFalse(can_retry('execution', 1, 'x', 'x',
                                   new_evidence=True))
        self.assertFalse(can_retry('build', 2, 'x', 'y', new_evidence=True))
        self.assertFalse(can_retry('judge', 2, 'x', 'y', new_evidence=True))

    def test_helper_rejects_invalid_arguments(self):
        for kind in ('report', 'retry', '', None, 1):
            with self.subTest(kind=repr(kind)):
                with self.assertRaises(ValueError):
                    retry_limit(kind)
                with self.assertRaises(ValueError):
                    can_retry(kind, 0)
        for attempts in (-1, True, False, 1.0, '1', None, 10 ** 400):
            with self.subTest(attempts=repr(attempts)):
                with self.assertRaises(ValueError):
                    can_retry('parse', attempts)
        for error in (123, True, ['same'], {'code': 'BAD'}):
            with self.subTest(error=repr(error)):
                with self.assertRaises(ValueError):
                    can_retry('parse', 0, error, None)
                with self.assertRaises(ValueError):
                    can_retry('parse', 0, None, error)
        for evidence in (1, 0, 'yes', None, []):
            with self.subTest(new_evidence=repr(evidence)):
                with self.assertRaises(ValueError):
                    can_retry('parse', 0, new_evidence=evidence)

    def test_config_overrides_limits_without_mutating_config(self):
        config = load_config()
        config['retries']['execution'] = 2
        config['retries']['build'] = 0
        config['retries']['judge_rounds'] = 1
        snapshot = copy.deepcopy(config)
        self.assertTrue(can_retry('execution', 1, 'a', 'b', config=config))
        self.assertFalse(can_retry('execution', 2, 'a', 'b', config=config))
        self.assertFalse(can_retry('build', 0, 'a', 'b', config=config))
        self.assertFalse(can_retry('judge', 1, 'a', 'b', config=config))
        self.assertTrue(can_retry('judge', 0, 'a', 'b', config=config))
        self.assertEqual(retry_limit('execution', config=config), 2)
        self.assertEqual(config, snapshot)

    def test_invalid_config_is_rejected(self):
        with self.assertRaises(ValueError):
            can_retry('parse', 0, config={'version': 1})
        bad = load_config()
        bad['retries']['execution'] = -1
        with self.assertRaises(ValueError):
            can_retry('execution', 0, config=bad)
        with self.assertRaises(ValueError):
            retry_limit('parse', config=bad)


if __name__ == '__main__':
    unittest.main()

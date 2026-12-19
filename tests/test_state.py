import copy
import hashlib
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import state


class AtomicSaveTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_roundtrip_unicode_creates_parents_is_deterministic_and_private(self):
        path = self.root / 'new' / 'nested' / 'state.json'
        value = {'标题': '中文 — café — \u2028', 'values': [True, None, 2.5]}
        state.save(path, value)

        raw = path.read_bytes()
        self.assertEqual(json.loads(raw.decode('utf-8')), value)
        self.assertIn('中文'.encode('utf-8'), raw)
        self.assertNotIn(b'\\u4e2d', raw)
        self.assertTrue(raw.endswith(b'\n'))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in path.parent.iterdir()), ['state.json'])

        other = self.root / 'other.json'
        state.save(other, {'values': value['values'], '标题': value['标题']})
        self.assertEqual(raw, other.read_bytes())

    def test_existing_mode_is_preserved_and_temp_is_replaced_in_same_directory(self):
        path = self.root / 'state.json'
        state.save(path, {'old': True})
        os.chmod(path, 0o640)
        seen = []
        real_replace = os.replace

        def capture(src, dst):
            seen.append((Path(src), Path(dst)))
            return real_replace(src, dst)

        with mock.patch.object(state.os, 'replace', side_effect=capture):
            state.save(path, {'new': True})
            state.save(path, {'new': 2})

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        self.assertEqual(json.loads(path.read_text('utf-8')), {'new': 2})
        self.assertEqual(len(seen), 2)
        self.assertEqual(len({src for src, _ in seen}), 2)
        for src, dst in seen:
            self.assertEqual(src.parent, path.parent)
            self.assertEqual(dst, path)
            self.assertNotEqual(src, path)
            self.assertFalse(src.exists())
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['state.json'])

    def test_invalid_values_keep_the_old_file_and_leave_no_temp_files(self):
        path = self.root / 'state.json'
        state.save(path, {'good': True})
        before = path.read_bytes()
        circular = []
        circular.append(circular)
        bad_values = [
            float('nan'), float('inf'), float('-inf'),
            {'nested': [float('nan')]}, {'x': object()}, {1: 'x'},
            {'x': {1, 2}}, {'x': b'raw'}, {'s': '\ud800'}, circular,
        ]
        for bad in bad_values:
            with self.subTest(value=repr(bad)):
                with self.assertRaises(ValueError):
                    state.save(path, bad)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual([p.name for p in self.root.iterdir()], ['state.json'])

        fresh_parent = self.root / 'not-created' / 'deeper'
        with self.assertRaises(ValueError):
            state.save(fresh_parent / 'state.json', {'bad': float('nan')})
        self.assertFalse(fresh_parent.exists())

    def test_fsync_failure_keeps_the_old_file_and_cleans_the_temp(self):
        path = self.root / 'state.json'
        state.save(path, {'old': True})
        before = path.read_bytes()
        with mock.patch.object(state.os, 'fsync', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                state.save(path, {'new': True})
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([p.name for p in self.root.iterdir()], ['state.json'])

    def test_replace_failure_keeps_the_old_file_and_cleans_the_temp(self):
        path = self.root / 'state.json'
        state.save(path, {'old': True})
        before = path.read_bytes()
        with mock.patch.object(state.os, 'replace', side_effect=OSError('replace failed')):
            with self.assertRaises(OSError):
                state.save(path, {'new': True})
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([p.name for p in self.root.iterdir()], ['state.json'])

    def test_symlink_targets_and_directories_are_rejected(self):
        target = self.root / 'target.json'
        target.write_text('{"old": true}', 'utf-8')
        link = self.root / 'state.json'
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            state.save(link, {'new': True})
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text('utf-8'), '{"old": true}')

        dangling = self.root / 'dangling.json'
        dangling.symlink_to(self.root / 'missing.json')
        with self.assertRaises(ValueError):
            state.save(dangling, {'new': True})
        self.assertTrue(dangling.is_symlink())
        self.assertFalse((self.root / 'missing.json').exists())

        directory = self.root / 'a-directory'
        directory.mkdir()
        with self.assertRaises(ValueError):
            state.save(directory, {'new': True})

    def test_load_rejects_non_finite_or_invalid_json(self):
        path = self.root / 'bad.json'
        for text in ('{"x": NaN}', '{"x": Infinity}', '{"x": 1e999}',
                     '{"x":', '[] tail'):
            with self.subTest(text=text):
                path.write_text(text, 'utf-8')
                with self.assertRaises(ValueError):
                    state.load(path)
        path.write_bytes(b'\xff')
        with self.assertRaises(ValueError):
            state.load(path)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_create_run_layout_and_collision_suffix(self):
        first = state.create_run(
            self.root, timestamp=datetime(2026, 12, 19, 15, 14, 28))
        self.assertEqual(first['run_id'], '20261219-151428')
        self.assertEqual(first['root'], str(self.root.resolve()))
        self.assertEqual(first['run_dir'], str(
            self.root.resolve() / '.report-to-crash-verify' / 'runs'
            / '20261219-151428'))
        self.assertEqual(first['state_path'], str(
            Path(first['run_dir']) / 'state.json'))
        self.assertEqual(json.loads(
            Path(first['state_path']).read_text('utf-8')), first['state'])
        self.assertEqual(first['state']['run_id'], first['run_id'])
        self.assertEqual(first['state']['findings'], {})
        self.assertIsNone(first['state']['fingerprint'])
        state.validate_state(first['state'])
        for name in ('input', 'logs', 'findings', 'reports'):
            self.assertTrue((Path(first['run_dir']) / name).is_dir())

        second = state.create_run(self.root, timestamp='20261219-151428')
        self.assertNotEqual(second['run_id'], first['run_id'])
        self.assertTrue(second['run_id'].startswith('20261219-151428-'))
        self.assertTrue(second['run_id'][len('20261219-151428-'):].isdigit())
        self.assertNotEqual(second['run_dir'], first['run_dir'])
        self.assertEqual(json.loads(
            Path(second['state_path']).read_text('utf-8')), second['state'])
        self.assertTrue(Path(second['run_dir']).is_dir())
        self.assertTrue(Path(first['state_path']).is_file())

        third = state.create_run(self.root, timestamp='20261219-151428')
        self.assertEqual(len({first['run_id'], second['run_id'],
                              third['run_id']}), 3)
        self.assertTrue(Path(third['run_dir']).is_dir())

    def test_invalid_timestamps_are_rejected(self):
        for bad in ('', '   ', '../escape', '20261219-151428/../../x',
                    '/tmp/escape', '2026-12-19', '20261399-999999', 17):
            with self.subTest(timestamp=bad):
                with self.assertRaises(ValueError):
                    state.create_run(self.root, timestamp=bad)
        self.assertFalse((self.root.parent / 'escape').exists())

    def test_create_run_rejects_a_symlinked_workspace_outside_root(self):
        with tempfile.TemporaryDirectory() as outside:
            outside_path = Path(outside)
            (self.root / '.report-to-crash-verify').symlink_to(
                outside_path, target_is_directory=True)
            with self.assertRaises(ValueError):
                state.create_run(self.root, timestamp='20261219-151428')
            self.assertEqual(list(outside_path.iterdir()), [])
        self.assertEqual([p.name for p in self.root.iterdir()],
                         ['.report-to-crash-verify'])

    def test_workspace_path_accepts_normal_missing_nested_paths(self):
        root = self.root.resolve()
        for ref in ('src/parser.c', 'src/modules/new file.c',
                    'docs/设计/说明.md', './src/./parser.c'):
            with self.subTest(ref=ref):
                path = state.workspace_path(self.root, ref)
                self.assertTrue(path.is_absolute())
                self.assertTrue(path.is_relative_to(root))
                self.assertFalse(path.exists())
        self.assertEqual(
            state.workspace_path(self.root, 'src/parser.c'),
            root / 'src' / 'parser.c')
        self.assertEqual(
            state.workspace_path(self.root, 'docs/设计/说明.md'),
            root / 'docs' / '设计' / '说明.md')
        with self.assertRaises(FileNotFoundError):
            state.workspace_path(self.root, 'src/parser.c', must_exist=True)
        target = root / 'src' / 'parser.c'
        target.parent.mkdir()
        target.write_text('x', 'utf-8')
        self.assertEqual(state.workspace_path(
            self.root, 'src/parser.c', must_exist=True), target)

    def test_workspace_path_rejects_absolute_traversal_and_odd_separators(self):
        bad_refs = [
            '', '   ', None, 7, b'src/a.c',
            '/etc/passwd', '//server/share', 'C:/Windows', 'C:\\Windows',
            'C:relative', '\\\\server\\share',
            '..', '../outside', 'src/../../outside', 'src\\outside',
            'src//outside', 'src/outside/', 'src/\x00x', 'src/line\nbreak',
            '%2e%2e/outside', 'src/%2e%2e/outside',
            '%2E%2E%5Coutside', '%252e%252e/outside', 'src%2foutside',
            'src/%252foutside', 'src／..／outside', 'src∕..∕outside',
        ]
        for ref in bad_refs:
            with self.subTest(ref=ref):
                with self.assertRaises(ValueError):
                    state.workspace_path(self.root, ref)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_workspace_path_rejects_symlink_escape_and_allows_inside_links(self):
        with tempfile.TemporaryDirectory() as outside:
            outside_path = Path(outside)
            secret = outside_path / 'secret.txt'
            secret.write_text('secret', 'utf-8')
            (self.root / 'escape').symlink_to(outside_path,
                                              target_is_directory=True)
            (self.root / 'leak.txt').symlink_to(secret)
            (self.root / 'future').symlink_to(outside_path / 'not-there',
                                              target_is_directory=True)
            for ref in ('escape/secret.txt', 'leak.txt', 'future/new.txt'):
                with self.subTest(ref=ref):
                    with self.assertRaises(ValueError):
                        state.workspace_path(self.root, ref)
        docs = self.root / 'docs'
        docs.mkdir()
        (docs / 'readme.md').write_text('ok', 'utf-8')
        (self.root / 'inside').symlink_to(docs, target_is_directory=True)
        self.assertEqual(state.workspace_path(self.root, 'inside/readme.md'),
                         docs.resolve() / 'readme.md')

    def test_finding_dir_validates_ids_creates_and_blocks_symlink_escape(self):
        run = state.create_run(self.root, timestamp='20261219-151428')
        run_dir = Path(run['run_dir'])
        expected = run_dir / 'findings' / 'FIND-001'
        self.assertFalse(expected.exists())
        self.assertEqual(state.finding_dir(run_dir, 'FIND-001'), expected)
        self.assertFalse(expected.exists())
        self.assertEqual(state.finding_dir(run_dir, 'FIND-001', create=True),
                         expected)
        self.assertTrue(expected.is_dir())
        self.assertTrue(state.finding_dir(run_dir, 'FIND-001', create=True).is_dir())
        for bad in ('', '   ', None, '../FIND-001', 'FIND/001', 'FIND\\001',
                    'FIND 001', 'FIND-001\n', '.hidden', 'FIND-001/..'):
            with self.subTest(finding_id=bad):
                with self.assertRaises(ValueError):
                    state.finding_dir(run_dir, bad, create=True)
        with tempfile.TemporaryDirectory() as outside:
            outside_path = Path(outside)
            (run_dir / 'findings' / 'FIND-999').symlink_to(
                outside_path, target_is_directory=True)
            with self.assertRaises(ValueError):
                state.finding_dir(run_dir, 'FIND-999', create=True)
            self.assertEqual(list(outside_path.iterdir()), [])



    def test_create_run_can_seed_an_independent_baseline_fingerprint(self):
        value = _test_fingerprint()
        original = copy.deepcopy(value)
        run = state.create_run(self.root, timestamp='20261219-151428',
                               fingerprint=value)
        self.assertEqual(run['state']['fingerprint'], original)
        self.assertEqual(json.loads(
            Path(run['state_path']).read_text('utf-8'))['fingerprint'], original)
        value['source_revision'] = 'caller-mutation'
        self.assertEqual(run['state']['fingerprint'], original)
        state.validate_state(run['state'])
        fresh = _test_fingerprint()
        inherited = state.new_state(fingerprint=fresh)
        state.validate_state(inherited)
        fresh['source_revision'] = 'another-caller-mutation'
        self.assertEqual(inherited['fingerprint']['source_revision'],
                         'git-abc123')
        bad = dict(original, version=99)
        with self.assertRaises(ValueError):
            state.create_run(self.root, timestamp='20261219-151429',
                             fingerprint=bad)
        self.assertFalse((self.root / '.report-to-crash-verify' / 'runs'
                          / '20261219-151429').exists())

    def test_default_timestamp_uses_the_run_id_format(self):
        run = state.create_run(self.root)
        self.assertRegex(run['run_id'], r'^\d{8}-\d{6}$')
        self.assertTrue(Path(run['run_dir']).is_dir())
        self.assertEqual(json.loads(Path(run['state_path']).read_text('utf-8')),
                         run['state'])
        state.validate_state(run['state'])


class FingerprintTests(unittest.TestCase):
    def args(self, **changes):
        values = {
            'input_report_digest': 'report-digest-v1',
            'source_revision': 'git-abc123',
            'working_tree_digest': 'tree-diff-v1',
            'build_config_digest': 'build-config-v1',
            'environment_digest': 'environment-v1',
            'skill_version': '1.0.0',
            'config_version': 'config-v1',
        }
        values.update(changes)
        return values

    def test_fingerprint_is_deterministic_versioned_canonical_and_field_sensitive(self):
        value = state.fingerprint(**self.args())
        self.assertEqual(set(value), {'version', 'digest', *state.FINGERPRINT_FIELDS})
        self.assertEqual(value['version'], state.FINGERPRINT_VERSION)
        self.assertRegex(value['digest'], r'^sha256:[0-9a-f]{64}$')
        body = {key: item for key, item in value.items() if key != 'digest'}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True,
                               separators=(',', ':')).encode('utf-8')
        self.assertEqual(value['digest'],
                         'sha256:' + hashlib.sha256(canonical).hexdigest())
        self.assertEqual(value, state.fingerprint(**self.args()))
        self.assertEqual(value, state.validate_fingerprint(
            json.loads(json.dumps(value))))
        for field in state.FINGERPRINT_FIELDS:
            with self.subTest(field=field):
                changed = state.fingerprint(
                    **self.args(**{field: 'changed-' + field}))
                self.assertNotEqual(changed['digest'], value['digest'])
                self.assertEqual(changed[field], 'changed-' + field)
                static_equal = (
                    state.stage_fingerprint(changed, 'static')
                    == state.stage_fingerprint(value, 'static'))
                dynamic_equal = (
                    state.stage_fingerprint(changed, 'dynamic')
                    == state.stage_fingerprint(value, 'dynamic'))
                self.assertEqual(static_equal, field == 'dynamic_input_digest')
                self.assertEqual(dynamic_equal, field == 'static_input_digest')

    def test_missing_unknown_or_tampered_fingerprints_are_rejected(self):
        value = state.fingerprint(**self.args())
        for field in state.REQUIRED_FINGERPRINT_FIELDS:
            with self.subTest(missing=field):
                missing = dict(value)
                del missing[field]
                with self.assertRaises(ValueError):
                    state.validate_fingerprint(missing)
                partial = self.args()
                del partial[field]
                with self.assertRaises(ValueError):
                    state.fingerprint(**partial)
        for bad in (None, '', '   ', 'unknown', 'UNKNOWN', 'none', 'n/a',
                    7, ['x']):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    state.fingerprint(**self.args(source_revision=bad))
        for version in (2, 0, True, '1', None):
            with self.subTest(version=version):
                bad = dict(value, version=version)
                with self.assertRaises(ValueError):
                    state.validate_fingerprint(bad)
        tampered = dict(value, source_revision='different')
        with self.assertRaises(ValueError):
            state.validate_fingerprint(tampered)
        with self.assertRaises(ValueError):
            state.validate_fingerprint(dict(value, unexpected='field'))
        for digest in ('0' * 64, 'sha256:' + 'A' * 64, 'md5:abc', None):
            with self.subTest(digest=digest):
                with self.assertRaises(ValueError):
                    state.validate_fingerprint(dict(value, digest=digest))

    def test_stage_fingerprints_keep_independent_evidence_scopes(self):
        base = state.fingerprint(**self.args())
        scopes = {stage: state.stage_fingerprint(base, stage)
                  for stage in state.STAGES}
        self.assertEqual(len(set(scopes.values())), 4)
        for digest in scopes.values():
            self.assertRegex(digest, r'^sha256:[0-9a-f]{64}$')

        static_changed = state.fingerprint(
            **self.args(static_input_digest='static-input-v2'))
        self.assertNotEqual(state.stage_fingerprint(static_changed, 'static'),
                            scopes['static'])
        self.assertEqual(state.stage_fingerprint(static_changed, 'dynamic'),
                         scopes['dynamic'])
        self.assertNotEqual(state.stage_fingerprint(static_changed, 'judge'),
                            scopes['judge'])
        self.assertNotEqual(state.stage_fingerprint(static_changed, 'report'),
                            scopes['report'])

        dynamic_changed = state.fingerprint(
            **self.args(dynamic_input_digest='dynamic-input-v2'))
        self.assertEqual(state.stage_fingerprint(dynamic_changed, 'static'),
                         scopes['static'])
        self.assertNotEqual(state.stage_fingerprint(dynamic_changed, 'dynamic'),
                            scopes['dynamic'])
        self.assertNotEqual(state.stage_fingerprint(dynamic_changed, 'judge'),
                            scopes['judge'])
        self.assertNotEqual(state.stage_fingerprint(dynamic_changed, 'report'),
                            scopes['report'])

        source_changed = state.fingerprint(
            **self.args(source_revision='git-def456'))
        self.assertNotEqual(state.stage_fingerprint(source_changed, 'static'),
                            scopes['static'])
        self.assertNotEqual(state.stage_fingerprint(source_changed, 'dynamic'),
                            scopes['dynamic'])
        with self.assertRaises(ValueError):
            state.stage_fingerprint(base, 'unknown')

    def test_digest_value_is_canonical_and_rejects_non_json_values(self):
        first = state.digest_value({'a': 1, 'b': ['中文', 2.5]})
        second = state.digest_value({'b': ('中文', 2.5), 'a': 1})
        self.assertEqual(first, second)
        self.assertRegex(first, r'^sha256:[0-9a-f]{64}$')
        with self.assertRaises(ValueError):
            state.digest_value({'bad': float('nan')})
        with self.assertRaises(ValueError):
            state.digest_value({'bad': object()})


def _test_fingerprint(**changes):
    fields = {
        'input_report_digest': 'report-digest-v1',
        'source_revision': 'git-abc123',
        'working_tree_digest': 'tree-diff-v1',
        'build_config_digest': 'build-config-v1',
        'environment_digest': 'environment-v1',
        'skill_version': '1.0.0',
        'config_version': 'config-v1',
    }
    fields.update(changes)
    return state.fingerprint(**fields)


class StateLifecycleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.fp = _test_fingerprint()
        self.state = state.new_state(run_id='run-1', fingerprint=self.fp)
        state.add_finding(self.state, 'FIND-001')

    def complete_all(self, fid='FIND-001'):
        for stage in state.STAGES:
            state.complete_stage(
                self.state, fid, stage,
                refs=[f'findings/{fid}/{stage}/result.json'])

    def test_finding_and_stage_ids_statuses_and_types_are_validated(self):
        finding = self.state['findings']['FIND-001']
        self.assertEqual(list(finding['stages']), list(state.STAGES))
        for stage in finding['stages'].values():
            self.assertEqual(stage['status'], 'PENDING')
            self.assertEqual(stage['attempt'], 0)
            self.assertEqual(stage['evidence_version'], 0)
            self.assertIsNone(stage['fingerprint'])
            self.assertIsNone(stage['evidence'])
            self.assertIsNone(stage['error'])
            self.assertEqual(stage['history'], [])
        state.validate_state(self.state)
        with self.assertRaises(ValueError):
            state.add_finding(self.state, 'FIND-001')
        for bad in ('', '   ', None, 7, '../FIND-001', 'FIND/001',
                    'FIND\\001', 'FIND 001', 'FIND-001\n', '.hidden',
                    'FIND-001/..', 'A' * 129):
            with self.subTest(finding_id=bad):
                with self.assertRaises(ValueError):
                    state.add_finding(self.state, bad)

        before = copy.deepcopy(self.state)
        invalid_calls = [
            ('FIND-001', 'bogus', 'RUNNING', {}),
            ('FIND-001', 'static', 'running', {}),
            ('FIND-001', 'static', 'DONE', {}),
            ('FIND-001', 'static', None, {}),
            ('FIND-001', 'static', 'PENDING', {}),
            ('../FIND-001', 'static', 'RUNNING', {}),
        ]
        for fid, stage, status, kwargs in invalid_calls:
            with self.subTest(fid=fid, stage=stage, status=status):
                with self.assertRaises(ValueError):
                    state.checkpoint(self.state, fid, stage, status, **kwargs)
        with self.assertRaises(KeyError):
            state.checkpoint(self.state, 'FIND-999', 'static', 'RUNNING')
        self.assertEqual(self.state, before)

        state.checkpoint(self.state, 'FIND-001', 'static', 'RUNNING')
        static = self.state['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['status'], 'RUNNING')
        self.assertEqual(static['attempt'], 1)
        self.assertEqual(static['fingerprint'], state.stage_fingerprint(
            self.fp, 'static'))
        state.checkpoint(self.state, 'FIND-001', 'static', 'FAILED',
                         error={'kind': 'review', 'message': 'failed'})
        self.assertEqual(static['status'], 'FAILED')
        self.assertEqual(static['attempt'], 1)
        self.assertEqual(static['error'],
                         {'kind': 'review', 'message': 'failed'})
        state.checkpoint(self.state, 'FIND-001', 'static', 'RUNNING')
        self.assertEqual(static['attempt'], 2)
        self.assertIsNone(static['error'])
        state.validate_state(self.state)

    def test_validate_state_rejects_bad_shapes_versions_and_mixed_evidence(self):
        state.complete_stage(self.state, 'FIND-001', 'static',
                             refs=['findings/FIND-001/static/result.json'])
        state.validate_state(self.state)
        stage_path = ('findings', 'FIND-001', 'stages', 'static')
        stage = self.state
        for key in stage_path:
            stage = stage[key]

        def stage_get(candidate):
            result = candidate
            for key in stage_path:
                result = result[key]
            return result

        def mutate(function):
            candidate = copy.deepcopy(self.state)
            function(candidate)
            return candidate

        def set_stage_value(key, value):
            return lambda candidate: stage_get(candidate).__setitem__(key, value)

        bad_states = [
            mutate(lambda c: c.__setitem__('version', 2)),
            mutate(lambda c: c.__setitem__('findings', [])),
            mutate(lambda c: c.__setitem__('run_id', '../bad')),
            mutate(lambda c: c.pop('run_id')),
            mutate(lambda c: c.pop('fingerprint')),
            mutate(lambda c: c['findings'].__setitem__('../bad', c['findings'].pop('FIND-001'))),
            mutate(lambda c: c['findings']['FIND-001']['stages'].pop('static')),
            mutate(lambda c: c['findings']['FIND-001']['stages'].__setitem__('extra', {})),
            mutate(set_stage_value('status', 'DONE')),
            mutate(set_stage_value('evidence', None)),
            mutate(set_stage_value('attempt', True)),
            mutate(set_stage_value('attempt', -1)),
            mutate(set_stage_value('evidence_version', True)),
            mutate(set_stage_value('evidence_version', -1)),
            mutate(set_stage_value('fingerprint', 'not-a-digest')),
            mutate(set_stage_value('evidence', [])),
            mutate(lambda c: stage_get(c)['evidence'].__setitem__('version', 99)),
            mutate(lambda c: stage_get(c)['evidence'].__setitem__(
                'fingerprint', 'sha256:' + '0' * 64)),
            mutate(lambda c: stage_get(c)['evidence'].__setitem__('refs', 'x')),
            mutate(lambda c: stage_get(c)['evidence'].__setitem__('refs', [''])),
            mutate(set_stage_value('history', {})),
            mutate(set_stage_value('error', object())),
            mutate(lambda c: stage_get(c).pop('evidence')),
            mutate(lambda c: stage_get(c).pop('fingerprint')),
        ]
        for index, candidate in enumerate(bad_states):
            with self.subTest(case=index):
                with self.assertRaises(ValueError):
                    state.validate_state(candidate)
        self.assertEqual(stage['status'], 'COMPLETED')
        self.assertIsNotNone(stage['evidence'])

    def test_completion_stamps_versioned_evidence_and_keeps_history(self):
        self.assertIsNone(state.validate_state(self.state))
        state.begin_stage(self.state, 'FIND-001', 'static')
        state.complete_stage(
            self.state, 'FIND-001', 'static',
            refs=['findings/FIND-001/static/result.json'],
            evidence={'summary': 'checked'})
        stage = self.state['findings']['FIND-001']['stages']['static']
        expected = state.stage_fingerprint(self.fp, 'static')
        self.assertEqual(stage['status'], 'COMPLETED')
        self.assertEqual(stage['attempt'], 1)
        self.assertEqual(stage['evidence_version'], 1)
        self.assertEqual(stage['fingerprint'], expected)
        self.assertEqual(stage['evidence'], {
            'refs': ['findings/FIND-001/static/result.json'],
            'summary': 'checked', 'version': 1, 'fingerprint': expected})
        state.validate_state(self.state)

        old = copy.deepcopy(stage['evidence'])
        state.complete_stage(self.state, 'FIND-001', 'static',
                             refs=['findings/FIND-001/static/result-v2.json'])
        self.assertEqual(stage['evidence_version'], 2)
        self.assertEqual(stage['evidence']['version'], 2)
        self.assertEqual(stage['history'], [old])
        self.assertEqual(old['version'], 1)
        state.validate_state(self.state)

        other = state.new_state(run_id='run-2', fingerprint=self.fp)
        state.add_finding(other, 'FIND-001')
        with self.assertRaises(ValueError):
            state.complete_stage(other, 'FIND-001', 'static',
                                 evidence={'version': 99, 'refs': []})
        with self.assertRaises(ValueError):
            state.complete_stage(other, 'FIND-001', 'static', evidence={
                'fingerprint': 'sha256:' + '0' * 64, 'refs': []})
        with self.assertRaises(ValueError):
            state.complete_stage(other, 'FIND-001', 'static', refs=[''])
        with self.assertRaises(ValueError):
            state.complete_stage(other, 'FIND-001', 'static', refs='ref.json')
        with self.assertRaises(KeyError):
            state.complete_stage(other, 'FIND-999', 'static', refs=[])
        self.assertEqual(other['findings']['FIND-001']['stages']['static']['status'],
                         'PENDING')

        no_fp = state.new_state(run_id='run-3')
        state.add_finding(no_fp, 'FIND-001')
        with self.assertRaises(ValueError):
            state.complete_stage(no_fp, 'FIND-001', 'static', refs=[])

    def test_checkpoints_are_saved_immediately_and_state_loads(self):
        path = self.root / 'state.json'
        state.save(path, self.state)
        state.add_finding(self.state, 'FIND-002', path=path)
        self.assertEqual(json.loads(path.read_text('utf-8')), self.state)
        state.begin_stage(self.state, 'FIND-001', 'static', path=path)
        on_disk = json.loads(path.read_text('utf-8'))
        self.assertEqual(on_disk['findings']['FIND-001']['stages']['static']['status'],
                         'RUNNING')
        state.complete_stage(self.state, 'FIND-001', 'static', refs=['result.json'],
                             path=path)
        self.assertEqual(json.loads(path.read_text('utf-8')), self.state)
        loaded = state.load_state(path)
        self.assertEqual(loaded, self.state)
        state.validate_state(loaded)
        self.assertEqual([p.name for p in self.root.iterdir()], ['state.json'])

    def test_recover_interrupts_stale_running_stage_and_resume_plan_skips_completed(self):
        path = self.root / 'state.json'
        state.save(path, self.state)
        state.complete_stage(self.state, 'FIND-001', 'static',
                             refs=['findings/FIND-001/static/result.json'],
                             path=path)
        state.begin_stage(self.state, 'FIND-001', 'dynamic', path=path)
        loaded = json.loads(path.read_text('utf-8'))
        self.assertEqual(
            loaded['findings']['FIND-001']['stages']['dynamic']['status'], 'RUNNING')

        result = state.recover(loaded, path=path)
        self.assertIs(result, loaded)
        stages = loaded['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['status'], 'COMPLETED')
        self.assertEqual(stages['dynamic']['status'], 'INTERRUPTED')
        self.assertEqual(stages['dynamic']['attempt'], 1)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(json.loads(path.read_text('utf-8')), loaded)
        self.assertTrue(state.stage_is_current(loaded, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_current(loaded, 'FIND-001', 'dynamic'))

        self.assertEqual(state.next_actions(loaded), [
            ('FIND-001', 'dynamic'), ('FIND-001', 'judge'),
            ('FIND-001', 'report')])
        self.assertEqual(state.next_actions(loaded, 'FIND-001'), [
            ('FIND-001', 'dynamic'), ('FIND-001', 'judge'),
            ('FIND-001', 'report')])
        state.recover(loaded, path=path)
        self.assertEqual(loaded['findings']['FIND-001']['stages']['dynamic']['status'],
                         'INTERRUPTED')
        self.assertEqual(json.loads(path.read_text('utf-8')), loaded)

        state.begin_stage(loaded, 'FIND-001', 'dynamic')
        state.complete_stage(loaded, 'FIND-001', 'dynamic',
                             refs=['findings/FIND-001/dynamic/result.json'])
        self.assertEqual(state.next_actions(loaded), [
            ('FIND-001', 'judge'), ('FIND-001', 'report')])
        self.assertTrue(state.stage_is_current(loaded, 'FIND-001', 'dynamic'))
        self.assertFalse(state.stage_is_current(loaded, 'FIND-001', 'judge'))

    def test_one_failed_branch_does_not_block_the_other_branch(self):
        state.begin_stage(self.state, 'FIND-001', 'static')
        state.checkpoint(self.state, 'FIND-001', 'static', 'FAILED',
                         error={'kind': 'review', 'message': 'no result'})
        state.begin_stage(self.state, 'FIND-001', 'dynamic')
        state.complete_stage(self.state, 'FIND-001', 'dynamic',
                             refs=['findings/FIND-001/dynamic/result.json'])
        stages = self.state['findings']['FIND-001']['stages']
        self.assertEqual(stages['static']['status'], 'FAILED')
        self.assertEqual(stages['dynamic']['status'], 'COMPLETED')
        self.assertFalse(state.stage_is_current(self.state, 'FIND-001', 'static'))
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'dynamic'))
        self.assertFalse(state.stage_is_current(self.state, 'FIND-001', 'judge'))
        self.assertEqual(state.next_actions(self.state), [
            ('FIND-001', 'judge'), ('FIND-001', 'report')])
        self.assertEqual(stages['static']['error'],
                         {'kind': 'review', 'message': 'no result'})
        state.validate_state(self.state)

    def test_rerun_resets_only_requested_stage_and_downstream_dependents(self):
        self.complete_all()
        stages = self.state['findings']['FIND-001']['stages']
        for stage in state.STAGES:
            self.assertTrue(state.stage_is_current(self.state, 'FIND-001', stage))
        self.assertEqual(state.next_actions(self.state), [])

        old_static = copy.deepcopy(stages['static']['evidence'])
        old_judge = copy.deepcopy(stages['judge']['evidence'])
        dynamic_before = copy.deepcopy(stages['dynamic'])
        state.rerun(self.state, 'FIND-001', 'static')
        self.assertEqual(stages['static']['status'], 'PENDING')
        self.assertIsNone(stages['static']['evidence'])
        self.assertIsNone(stages['static']['fingerprint'])
        self.assertIsNone(stages['static']['error'])
        self.assertEqual(stages['static']['evidence_version'], 1)
        self.assertEqual(stages['static']['history'], [old_static])
        self.assertEqual(stages['dynamic'], dynamic_before)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['judge']['history'], [old_judge])
        self.assertIsNone(stages['judge']['evidence'])
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(state.next_actions(self.state), [
            ('FIND-001', 'static'), ('FIND-001', 'judge'),
            ('FIND-001', 'report')])
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'dynamic'))
        self.assertFalse(state.stage_is_current(self.state, 'FIND-001', 'static'))
        state.validate_state(self.state)

        state.complete_stage(self.state, 'FIND-001', 'static',
                             refs=['findings/FIND-001/static/result-v2.json'])
        self.assertEqual(stages['static']['evidence_version'], 2)
        self.assertEqual(stages['dynamic'], dynamic_before)
        state.complete_stage(self.state, 'FIND-001', 'judge', refs=['judge-v2'])
        state.complete_stage(self.state, 'FIND-001', 'report', refs=['report-v2'])
        for stage in state.STAGES:
            self.assertTrue(state.stage_is_current(self.state, 'FIND-001', stage))

        static_before = copy.deepcopy(stages['static'])
        old_dynamic = copy.deepcopy(stages['dynamic']['evidence'])
        state.rerun(self.state, 'FIND-001', ['dynamic'])
        self.assertEqual(stages['static'], static_before)
        self.assertEqual(stages['dynamic']['status'], 'PENDING')
        self.assertEqual(stages['dynamic']['history'], [old_dynamic])
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'static'))
        state.complete_stage(self.state, 'FIND-001', 'dynamic', refs=['dynamic-v2'])
        state.complete_stage(self.state, 'FIND-001', 'judge', refs=['judge-v3'])
        state.complete_stage(self.state, 'FIND-001', 'report', refs=['report-v3'])

        static_evidence = copy.deepcopy(stages['static']['evidence'])
        dynamic_evidence = copy.deepcopy(stages['dynamic']['evidence'])
        judge_evidence = copy.deepcopy(stages['judge']['evidence'])
        old_report = copy.deepcopy(stages['report']['evidence'])
        state.rerun(self.state, 'FIND-001', 'report')
        self.assertEqual(stages['static']['evidence'], static_evidence)
        self.assertEqual(stages['dynamic']['evidence'], dynamic_evidence)
        self.assertEqual(stages['judge']['evidence'], judge_evidence)
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(stages['report']['history'][-1], old_report)
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'static'))
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'dynamic'))
        self.assertTrue(state.stage_is_current(self.state, 'FIND-001', 'judge'))
        self.assertFalse(state.stage_is_current(self.state, 'FIND-001', 'report'))
        self.assertEqual(state.next_actions(self.state), [('FIND-001', 'report')])
        state.complete_stage(self.state, 'FIND-001', 'report', refs=['report-v4'])
        self.assertEqual(stages['report']['evidence_version'], 4)
        self.assertEqual(stages['static']['evidence'], static_evidence)
        self.assertEqual(stages['dynamic']['evidence'], dynamic_evidence)
        self.assertTrue(all(state.stage_is_current(self.state, 'FIND-001', s)
                            for s in state.STAGES))
        self.assertEqual(state.next_actions(self.state), [])

        before = copy.deepcopy(self.state)
        for bad in ([], ['bogus'], '', ['report', 'bogus']):
            with self.subTest(stages=bad):
                with self.assertRaises(ValueError):
                    state.rerun(self.state, 'FIND-001', bad)
        self.assertEqual(self.state, before)

    def test_stage_currentness_rejects_stale_unknown_and_missing_versions(self):
        self.complete_all()
        for stage in state.STAGES:
            self.assertTrue(state.stage_is_current(self.state, 'FIND-001', stage))
        stale = copy.deepcopy(self.state)
        stale['fingerprint'] = _test_fingerprint(source_revision='git-def456')
        for stage in state.STAGES:
            self.assertFalse(state.stage_is_current(stale, 'FIND-001', stage))
        state.validate_state(stale)

        for bad_fp in (None, dict(self.fp, version=99),
                       {k: v for k, v in self.fp.items() if k != 'source_revision'},
                       dict(self.fp, digest='sha256:' + '0' * 64), 'not-a-fingerprint'):
            with self.subTest(fingerprint=bad_fp):
                unusable = copy.deepcopy(self.state)
                unusable['fingerprint'] = bad_fp
                for stage in state.STAGES:
                    self.assertFalse(state.stage_is_current(
                        unusable, 'FIND-001', stage))

        with self.assertRaises(ValueError):
            state.stage_is_current(self.state, '../bad', 'static')
        with self.assertRaises(ValueError):
            state.stage_is_current(self.state, 'FIND-001', 'bogus')
        with self.assertRaises(KeyError):
            state.stage_is_current(self.state, 'FIND-999', 'static')

    def test_completed_stages_require_non_empty_explicit_refs(self):
        for kwargs in ({}, {'refs': []}, {'evidence': {}},
                       {'evidence': {'refs': []}},
                       {'evidence': {'refs': ['   ']}},
                       {'refs': ('',)}):
            with self.subTest(kwargs=kwargs):
                value = state.new_state(run_id='run-1', fingerprint=self.fp)
                state.add_finding(value, 'FIND-001')
                with self.assertRaises(ValueError):
                    state.complete_stage(
                        value, 'FIND-001', 'static', **kwargs)
                self.assertEqual(
                    value['findings']['FIND-001']['stages']['static']['status'],
                    'PENDING')
        with self.assertRaises(ValueError):
            state.checkpoint(
                self.state, 'FIND-001', 'static', 'COMPLETED',
                evidence={'refs': [], 'summary': 'no artifact'})
        self.assertEqual(
            self.state['findings']['FIND-001']['stages']['static']['status'],
            'PENDING')

    def test_direct_completion_counts_an_attempt_without_double_counting(self):
        state.complete_stage(
            self.state, 'FIND-001', 'static', refs=['static-v1'])
        static = self.state['findings']['FIND-001']['stages']['static']
        self.assertEqual(static['attempt'], 1)
        state.complete_stage(
            self.state, 'FIND-001', 'static', refs=['static-v2'])
        self.assertEqual(static['attempt'], 2)

        state.begin_stage(self.state, 'FIND-001', 'dynamic')
        dynamic = self.state['findings']['FIND-001']['stages']['dynamic']
        self.assertEqual(dynamic['attempt'], 1)
        state.complete_stage(
            self.state, 'FIND-001', 'dynamic', refs=['dynamic-v1'])
        self.assertEqual(dynamic['attempt'], 1)
        state.begin_stage(self.state, 'FIND-001', 'dynamic')
        self.assertEqual(dynamic['attempt'], 2)
        state.complete_stage(
            self.state, 'FIND-001', 'dynamic', refs=['dynamic-v2'])
        self.assertEqual(dynamic['attempt'], 2)
        state.validate_state(self.state)

    def test_failed_save_rolls_back_add_finding_and_checkpoints(self):
        path = self.root / 'state.json'
        with mock.patch.object(state, 'save', side_effect=OSError('disk full')):
            before = copy.deepcopy(self.state)
            with self.assertRaises(OSError):
                state.add_finding(self.state, 'FIND-002', path=path)
            self.assertEqual(self.state, before)
            with self.assertRaises(OSError):
                state.begin_stage(
                    self.state, 'FIND-001', 'static', path=path)
            self.assertEqual(self.state, before)
            with self.assertRaises(OSError):
                state.complete_stage(
                    self.state, 'FIND-001', 'static',
                    refs=['static-v1'], path=path)
            self.assertEqual(self.state, before)

    def test_failed_save_rolls_back_completion_history_and_rerun(self):
        path = self.root / 'state.json'
        state.complete_stage(
            self.state, 'FIND-001', 'static', refs=['static-v1'])
        before = copy.deepcopy(self.state)
        with mock.patch.object(state, 'save', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                state.complete_stage(
                    self.state, 'FIND-001', 'static',
                    refs=['static-v2'], path=path)
            self.assertEqual(self.state, before)
            with self.assertRaises(OSError):
                state.rerun(
                    self.state, 'FIND-001', 'static', path=path)
            self.assertEqual(self.state, before)
        state.validate_state(self.state)

    def test_failed_save_rolls_back_recover(self):
        path = self.root / 'state.json'
        state.begin_stage(self.state, 'FIND-001', 'static')
        before = copy.deepcopy(self.state)
        with mock.patch.object(state, 'save', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                state.recover(self.state, path=path)
        self.assertEqual(self.state, before)
        self.assertEqual(
            self.state['findings']['FIND-001']['stages']['static']['status'],
            'RUNNING')


class ArtifactReuseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.run = state.create_run(self.root, timestamp='20261219-151428')
        self.run_dir = Path(self.run['run_dir'])
        self.fp = _test_fingerprint()
        self.state = state.new_state(
            run_id=self.run['run_id'], fingerprint=self.fp)
        state.add_finding(self.state, 'FIND-001')

    def artifact(self, ref, content='result'):
        path = self.run_dir / ref
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, 'utf-8')
        return path

    def test_reuse_requires_existing_regular_non_empty_artifact_files(self):
        ref = 'findings/FIND-001/static/result.json'
        state.complete_stage(self.state, 'FIND-001', 'static', refs=[ref])
        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path = self.artifact(ref)
        self.assertTrue(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path.write_text('', 'utf-8')
        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path.write_text('result', 'utf-8')
        self.assertTrue(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path.unlink()
        path.mkdir()
        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path.rmdir()
        path.write_text('result', 'utf-8')
        self.assertTrue(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))
        path.unlink()
        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static'))

    def test_reuse_rejects_empty_refs_list_and_stale_structural_state(self):
        ref = 'findings/FIND-001/static/result.json'
        self.artifact(ref)
        state.complete_stage(self.state, 'FIND-001', 'static', refs=[ref])
        mutated = copy.deepcopy(self.state)
        mutated['findings']['FIND-001']['stages']['static']['evidence']['refs'] = []
        state.validate_state(mutated)
        self.assertTrue(state.stage_is_current(
            mutated, 'FIND-001', 'static'))
        self.assertFalse(state.stage_is_reusable(
            mutated, self.run_dir, 'FIND-001', 'static'))

        stale = copy.deepcopy(self.state)
        stale['fingerprint'] = _test_fingerprint(source_revision='git-def456')
        self.assertFalse(state.stage_is_reusable(
            stale, self.run_dir, 'FIND-001', 'static'))

    def test_reuse_rejects_missing_escaping_and_directory_symlinks(self):
        ref = 'findings/FIND-001/static/result.json'
        state.complete_stage(self.state, 'FIND-001', 'static', refs=[ref])
        with tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / 'secret.txt'
            secret.write_text('secret', 'utf-8')
            path = self.run_dir / ref
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(secret)
            self.assertFalse(state.stage_is_reusable(
                self.state, self.run_dir, 'FIND-001', 'static'))
            path.unlink()
            outside_dir = Path(outside) / 'artifacts'
            outside_dir.mkdir()
            (outside_dir / 'result.json').write_text('secret', 'utf-8')
            path.symlink_to(outside_dir, target_is_directory=True)
            self.assertFalse(state.stage_is_reusable(
                self.state, self.run_dir, 'FIND-001', 'static'))

    def test_reuse_validator_confirms_each_ref_and_rejection_is_false(self):
        first = 'findings/FIND-001/static/first.json'
        second = 'findings/FIND-001/static/second.json'
        first_path = self.artifact(first, '{"version": 1}')
        second_path = self.artifact(second, '{"version": 1}')
        state.complete_stage(
            self.state, 'FIND-001', 'static', refs=[first, second],
            evidence={'kind': 'static'})
        expected = state.stage_fingerprint(self.fp, 'static')
        calls = []

        def accept(path, stage, evidence):
            calls.append((Path(path), stage, copy.deepcopy(evidence)))
            return (stage == 'static'
                    and evidence['version'] == 1
                    and evidence['fingerprint'] == expected
                    and Path(path).read_text('utf-8') == '{"version": 1}')

        self.assertTrue(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static',
            validator=accept))
        self.assertEqual(calls, [
            (first_path.resolve(), 'static', self.state['findings']
             ['FIND-001']['stages']['static']['evidence']),
            (second_path.resolve(), 'static', self.state['findings']
             ['FIND-001']['stages']['static']['evidence'])])
        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static',
            validator=lambda path, stage, evidence: False))

        def reject(path, stage, evidence):
            raise ValueError('artifact does not match evidence')

        self.assertFalse(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static',
            validator=reject))

        def mutate(path, stage, evidence):
            evidence['refs'].clear()
            evidence['version'] = 999
            return True

        self.assertTrue(state.stage_is_reusable(
            self.state, self.run_dir, 'FIND-001', 'static',
            validator=mutate))
        self.assertEqual(
            self.state['findings']['FIND-001']['stages']['static']
            ['evidence']['refs'], [first, second])


class CreateRunAtomicityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.timestamp = '20261219-151428'
        self.runs = self.root / '.report-to-crash-verify' / 'runs'

    def test_state_save_failure_removes_new_run_and_reuses_the_same_id(self):
        with mock.patch.object(state, 'save', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual(list(self.runs.iterdir()), [])
        result = state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual(result['run_id'], self.timestamp)
        self.assertEqual([p.name for p in self.runs.iterdir()], [self.timestamp])
        state.validate_state(result['state'])

    def test_save_failure_cleans_only_the_new_run_and_keeps_other_runs(self):
        first = state.create_run(self.root, timestamp=self.timestamp)
        first_state = Path(first['state_path']).read_bytes()
        with mock.patch.object(state, 'save', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual([p.name for p in self.runs.iterdir()], [self.timestamp])
        self.assertTrue(Path(first['run_dir']).is_dir())
        self.assertEqual(Path(first['state_path']).read_bytes(), first_state)
        second = state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual(second['run_id'], f'{self.timestamp}-1')
        self.assertTrue(Path(second['run_dir']).is_dir())

    def test_child_directory_failure_removes_partial_run_and_reuses_suffix(self):
        first = state.create_run(self.root, timestamp=self.timestamp)
        original = Path.mkdir

        def fail_reports(directory, *args, **kwargs):
            if directory.name == 'reports':
                raise OSError('cannot create reports')
            return original(directory, *args, **kwargs)

        with mock.patch.object(Path, 'mkdir', fail_reports):
            with self.assertRaises(OSError):
                state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual([p.name for p in self.runs.iterdir()], [self.timestamp])
        self.assertTrue(Path(first['state_path']).is_file())
        second = state.create_run(self.root, timestamp=self.timestamp)
        self.assertEqual(second['run_id'], f'{self.timestamp}-1')
        for name in ('input', 'logs', 'findings', 'reports'):
            self.assertTrue((Path(second['run_dir']) / name).is_dir())

    @unittest.skipIf(not hasattr(os, 'geteuid') or os.geteuid() == 0,
                     'requires a non-root POSIX user')
    def test_read_only_workspace_keeps_permission_error_as_oserror(self):
        self.root.chmod(0o500)
        try:
            with self.assertRaises(PermissionError) as caught:
                state.create_run_in_workspace(
                    self.root, timestamp=self.timestamp)
            self.assertNotIsInstance(caught.exception, ValueError)
        finally:
            self.root.chmod(0o755)
        self.assertFalse((self.root / 'runs').exists())


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.fp = _test_fingerprint()

    def fresh(self):
        value = state.new_state(run_id='run-1', fingerprint=self.fp)
        state.add_finding(value, 'FIND-001')
        return value

    def test_terminal_limitations_require_a_nonblank_reason(self):
        for terminal in ('FAILED', 'SKIPPED', 'BLOCKED'):
            for reason in ('no authorized test service',
                           {'kind': 'review', 'message': 'not reproducible'},
                           {'reason': 'build unavailable'}):
                with self.subTest(status=terminal, reason=reason):
                    value = self.fresh()
                    state.checkpoint(
                        value, 'FIND-001', 'static', terminal, error=reason)
                    self.assertTrue(state.branch_resolved(
                        value, 'FIND-001', 'static'))
                    self.assertFalse(state.stage_is_current(
                        value, 'FIND-001', 'static'))
                    self.assertFalse(state.stage_is_reusable(
                        value, Path('/does/not/exist'), 'FIND-001', 'static'))

        silence = (None, '', '   ', {}, {'kind': 'review'},
                   {'message': '   '}, {'reason': None}, [])
        for reason in silence:
            with self.subTest(no_reason=reason):
                value = self.fresh()
                if reason is None:
                    state.checkpoint(
                        value, 'FIND-001', 'static', 'FAILED')
                else:
                    state.checkpoint(
                        value, 'FIND-001', 'static', 'FAILED', error=reason)
                self.assertFalse(state.branch_resolved(
                    value, 'FIND-001', 'static'))

    def test_branch_resolution_requires_matching_baseline_and_rejects_nonterminal(self):
        value = self.fresh()
        for stage in ('static', 'dynamic'):
            self.assertFalse(state.branch_resolved(
                value, 'FIND-001', stage))
        state.checkpoint(
            value, 'FIND-001', 'static', 'FAILED',
            error={'kind': 'review', 'message': 'no result'})
        self.assertTrue(state.branch_resolved(
            value, 'FIND-001', 'static'))
        stale = copy.deepcopy(value)
        stale['fingerprint'] = _test_fingerprint(
            source_revision='git-def456')
        self.assertFalse(state.branch_resolved(
            stale, 'FIND-001', 'static'))

        for status in ('RUNNING', 'INTERRUPTED'):
            with self.subTest(status=status):
                running = self.fresh()
                state.checkpoint(
                    running, 'FIND-001', 'static', status,
                    error='not finished')
                self.assertFalse(state.branch_resolved(
                    running, 'FIND-001', 'static'))
        with self.assertRaises(ValueError):
            state.branch_resolved(
                value, 'FIND-001', 'judge')

    def test_recorded_limitation_persists_through_checkpoint_and_load(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'state.json'
            value = self.fresh()
            state.checkpoint(
                value, 'FIND-001', 'dynamic', 'BLOCKED',
                error={'kind': 'authorization', 'message': 'host not authorized'},
                path=path)
            loaded = state.load_state(path)
            self.assertEqual(
                loaded['findings']['FIND-001']['stages']['dynamic']['error'],
                {'kind': 'authorization',
                 'message': 'host not authorized'})
            self.assertTrue(state.branch_resolved(
                loaded, 'FIND-001', 'dynamic'))

    def test_judge_and_report_readiness_with_a_terminal_limitation(self):
        for terminal in ('FAILED', 'SKIPPED', 'BLOCKED'):
            for limited, other in (('static', 'dynamic'),
                                   ('dynamic', 'static')):
                with self.subTest(status=terminal, limited=limited):
                    value = self.fresh()
                    state.checkpoint(
                        value, 'FIND-001', limited, terminal,
                        error={'kind': 'limitation',
                               'message': 'no approved test service'})
                    state.complete_stage(
                        value, 'FIND-001', other, refs=[f'{other}.json'])
                    self.assertTrue(state.branch_resolved(
                        value, 'FIND-001', 'static'))
                    self.assertTrue(state.branch_resolved(
                        value, 'FIND-001', 'dynamic'))
                    self.assertFalse(state.stage_is_current(
                        value, 'FIND-001', 'judge'))
                    self.assertFalse(state.stage_is_current(
                        value, 'FIND-001', 'report'))
                    self.assertEqual(state.ready_actions(value), [
                        ('FIND-001', 'judge')])
                    state.complete_stage(
                        value, 'FIND-001', 'judge', refs=['judge.json'])
                    self.assertTrue(state.stage_is_current(
                        value, 'FIND-001', 'judge'))
                    self.assertFalse(state.stage_is_current(
                        value, 'FIND-001', 'report'))
                    self.assertEqual(state.ready_actions(value), [
                        ('FIND-001', 'report')])
                    state.complete_stage(
                        value, 'FIND-001', 'report', refs=['report.json'])
                    self.assertTrue(state.stage_is_current(
                        value, 'FIND-001', 'report'))
                    self.assertEqual(state.ready_actions(value), [])
                    self.assertEqual(
                        state.ready_actions(value, 'FIND-001'), [])

    def test_failed_without_reason_does_not_unlock_judge_or_report(self):
        for reason in (None, '', '   ', {'kind': 'review'}, {'message': ''}):
            with self.subTest(reason=reason):
                value = self.fresh()
                if reason is None:
                    state.checkpoint(
                        value, 'FIND-001', 'static', 'FAILED')
                else:
                    state.checkpoint(
                        value, 'FIND-001', 'static', 'FAILED', error=reason)
                state.complete_stage(
                    value, 'FIND-001', 'dynamic', refs=['dynamic.json'])
                self.assertFalse(state.branch_resolved(
                    value, 'FIND-001', 'static'))
                self.assertFalse(state.stage_is_current(
                    value, 'FIND-001', 'judge'))
                self.assertEqual(state.ready_actions(value), [])

    def test_ready_actions_waits_for_upstream_and_keeps_interrupted_work(self):
        value = self.fresh()
        self.assertEqual(state.next_actions(value), [
            ('FIND-001', 'static'), ('FIND-001', 'dynamic'),
            ('FIND-001', 'judge'), ('FIND-001', 'report')])
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'static'), ('FIND-001', 'dynamic')])

        state.complete_stage(
            value, 'FIND-001', 'static', refs=['static.json'])
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'dynamic')])
        state.begin_stage(value, 'FIND-001', 'dynamic')
        self.assertEqual(state.ready_actions(value), [])
        state.recover(value)
        self.assertEqual(
            value['findings']['FIND-001']['stages']['dynamic']['status'],
            'INTERRUPTED')
        self.assertFalse(state.branch_resolved(
            value, 'FIND-001', 'dynamic'))
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'dynamic')])
        self.assertEqual(state.next_actions(value), [
            ('FIND-001', 'dynamic'), ('FIND-001', 'judge'),
            ('FIND-001', 'report')])
        state.complete_stage(
            value, 'FIND-001', 'dynamic', refs=['dynamic.json'])
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'judge')])
        state.complete_stage(
            value, 'FIND-001', 'judge', refs=['judge.json'])
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'report')])
        state.complete_stage(
            value, 'FIND-001', 'report', refs=['report.json'])
        self.assertEqual(state.ready_actions(value), [])

        other = self.fresh()
        state.begin_stage(other, 'FIND-001', 'static')
        state.recover(other)
        state.complete_stage(
            other, 'FIND-001', 'dynamic', refs=['dynamic.json'])
        self.assertFalse(state.branch_resolved(
            other, 'FIND-001', 'static'))
        self.assertEqual(state.ready_actions(other), [
            ('FIND-001', 'static')])

    def test_ready_actions_orders_findings_and_validates_the_filter(self):
        value = self.fresh()
        state.add_finding(value, 'FIND-002')
        self.assertEqual(state.ready_actions(value), [
            ('FIND-001', 'static'), ('FIND-001', 'dynamic'),
            ('FIND-002', 'static'), ('FIND-002', 'dynamic')])
        self.assertEqual(state.ready_actions(value, 'FIND-002'), [
            ('FIND-002', 'static'), ('FIND-002', 'dynamic')])
        with self.assertRaises(ValueError):
            state.ready_actions(value, '../bad')
        with self.assertRaises(KeyError):
            state.ready_actions(value, 'FIND-999')



class InvalidationTests(unittest.TestCase):
    def setUp(self):
        self.fp = _test_fingerprint()

    def fresh_all(self, fingerprint=None):
        value = state.new_state(run_id='run-1',
                                fingerprint=self.fp if fingerprint is None else fingerprint)
        state.add_finding(value, 'FIND-001')
        for stage in state.STAGES:
            state.complete_stage(
                value, 'FIND-001', stage,
                refs=[f'findings/FIND-001/{stage}/result.json'])
        for stage in state.STAGES:
            self.assertTrue(state.stage_is_current(value, 'FIND-001', stage))
        return value

    def assert_only_stages_unusable(self, value, usable):
        for stage in state.STAGES:
            with self.subTest(stage=stage, usable=usable):
                self.assertEqual(
                    state.stage_is_current(value, 'FIND-001', stage),
                    stage in usable)

    def test_static_only_change_preserves_dynamic_and_invalidates_judge_report(self):
        value = self.fresh_all()
        stages = value['findings']['FIND-001']['stages']
        old_static = copy.deepcopy(stages['static']['evidence'])
        old_judge = copy.deepcopy(stages['judge']['evidence'])
        old_report = copy.deepcopy(stages['report']['evidence'])
        dynamic_before = copy.deepcopy(stages['dynamic'])
        new_fp = _test_fingerprint(static_input_digest='static-context-v2')
        before_history = list(stages['dynamic']['history'])

        result = state.invalidate(value, self.fp, new_fp)
        self.assertIs(result, value)
        self.assertEqual(value['fingerprint'], new_fp)
        self.assertEqual(stages['static']['status'], 'PENDING')
        self.assertIsNone(stages['static']['evidence'])
        self.assertEqual(stages['static']['history'][-1], old_static)
        self.assertEqual(stages['static']['evidence_version'], 1)
        self.assertEqual(stages['dynamic'], dynamic_before)
        self.assertEqual(stages['dynamic']['status'], 'COMPLETED')
        self.assertEqual(stages['dynamic']['history'], before_history)
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['judge']['history'][-1], old_judge)
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(stages['report']['history'][-1], old_report)
        self.assertIsNone(stages['judge']['evidence'])
        self.assertIsNone(stages['report']['evidence'])
        self.assert_only_stages_unusable(value, {'dynamic'})
        self.assertEqual(state.next_actions(value), [
            ('FIND-001', 'static'), ('FIND-001', 'judge'),
            ('FIND-001', 'report')])
        state.validate_state(value)

        state.complete_stage(value, 'FIND-001', 'static', refs=['static-v2'])
        self.assertEqual(stages['static']['evidence_version'], 2)
        self.assertEqual(stages['dynamic'], dynamic_before)
        state.complete_stage(value, 'FIND-001', 'judge', refs=['judge-v2'])
        state.complete_stage(value, 'FIND-001', 'report', refs=['report-v2'])
        self.assert_only_stages_unusable(value, set(state.STAGES))

    def test_dynamic_only_change_preserves_static(self):
        value = self.fresh_all()
        stages = value['findings']['FIND-001']['stages']
        static_before = copy.deepcopy(stages['static'])
        new_fp = _test_fingerprint(dynamic_input_digest='dynamic-context-v2')
        state.invalidate(value, self.fp, new_fp)
        self.assertEqual(stages['static'], static_before)
        self.assertEqual(stages['dynamic']['status'], 'PENDING')
        self.assertEqual(stages['judge']['status'], 'PENDING')
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assert_only_stages_unusable(value, {'static'})
        self.assertEqual(value['fingerprint'], new_fp)

    def test_global_changes_invalidate_both_branches(self):
        changes = [
            {'input_report_digest': 'report-v2'},
            {'source_revision': 'git-def456'},
            {'working_tree_digest': 'tree-diff-v2'},
            {'build_config_digest': 'build-config-v2'},
            {'environment_digest': 'environment-v2'},
            {'skill_version': '2.0.0'},
            {'config_version': 'config-v2'},
        ]
        for change in changes:
            with self.subTest(change=change):
                value = self.fresh_all()
                stages = value['findings']['FIND-001']['stages']
                old_evidence = {stage: copy.deepcopy(stages[stage]['evidence'])
                                for stage in state.STAGES}
                new_fp = _test_fingerprint(**change)
                state.invalidate(value, self.fp, new_fp)
                self.assertEqual(value['fingerprint'], new_fp)
                for stage in state.STAGES:
                    self.assertEqual(stages[stage]['status'], 'PENDING')
                    self.assertIsNone(stages[stage]['evidence'])
                    self.assertIn(old_evidence[stage],
                                  stages[stage]['history'])
                self.assert_only_stages_unusable(value, set())
                self.assertEqual(state.next_actions(value), [
                    ('FIND-001', stage) for stage in state.STAGES])
                state.validate_state(value)

    def test_unknown_or_ambiguous_impact_forces_both_branches(self):
        for categories in ({'unknown'}, {'new-unclassified-input'},
                           {'static'}, {'dynamic'}):
            with self.subTest(categories=categories):
                value = self.fresh_all()
                new_fp = _test_fingerprint(static_input_digest='static-v2')
                state.invalidate(value, self.fp, new_fp,
                                 changed_inputs=categories)
                if categories == {'static'}:
                    self.assert_only_stages_unusable(value, {'dynamic'})
                else:
                    self.assert_only_stages_unusable(value, set())
                    self.assertEqual(
                        value['findings']['FIND-001']['stages']['dynamic']['status'],
                        'PENDING')

        value = self.fresh_all()
        globally_changed = _test_fingerprint(source_revision='git-def456')
        state.invalidate(value, self.fp, globally_changed,
                         changed_inputs={'static'})
        self.assert_only_stages_unusable(value, set())

    def test_declared_report_only_invalidation_preserves_all_evidence(self):
        value = self.fresh_all()
        stages = value['findings']['FIND-001']['stages']
        preserved = {stage: copy.deepcopy(stages[stage])
                     for stage in ('static', 'dynamic', 'judge')}
        old_report = copy.deepcopy(stages['report']['evidence'])
        state.invalidate_stages(value, {'report'})
        for stage, before in preserved.items():
            self.assertEqual(stages[stage], before)
        self.assertEqual(stages['report']['status'], 'PENDING')
        self.assertEqual(stages['report']['history'][-1], old_report)
        self.assert_only_stages_unusable(value, {'static', 'dynamic', 'judge'})
        self.assertEqual(state.next_actions(value), [('FIND-001', 'report')])
        state.complete_stage(value, 'FIND-001', 'report', refs=['report-v2'])
        self.assertEqual(stages['report']['evidence_version'], 2)
        self.assert_only_stages_unusable(value, set(state.STAGES))

        unchanged = self.fresh_all()
        before = copy.deepcopy(unchanged)
        state.invalidate(unchanged, self.fp, self.fp)
        self.assertEqual(unchanged, before)
        state.invalidate(unchanged, self.fp, self.fp, changed_inputs=())
        self.assertEqual(unchanged, before)

    def test_missing_or_unknown_versions_disable_reuse_and_force_all_stages(self):
        for new_fp in (None, dict(self.fp, version=99),
                       {k: v for k, v in self.fp.items() if k != 'version'},
                       dict(self.fp, digest='sha256:' + '0' * 64)):
            with self.subTest(new_fingerprint=new_fp):
                value = self.fresh_all()
                stages = value['findings']['FIND-001']['stages']
                state.invalidate(value, self.fp, new_fp)
                self.assertIsNone(value['fingerprint'])
                self.assert_only_stages_unusable(value, set())
                for stage in state.STAGES:
                    self.assertEqual(stages[stage]['status'], 'PENDING')
                state.validate_state(value)

        for old_fp in (None, dict(self.fp, version=99),
                       {k: v for k, v in self.fp.items() if k != 'version'}):
            with self.subTest(old_fingerprint=old_fp):
                value = self.fresh_all()
                before = copy.deepcopy(value)
                state.invalidate(value, old_fp, self.fp)
                self.assertEqual(value, before)
                self.assert_only_stages_unusable(value, set(state.STAGES))

        for old_fp in (None, dict(self.fp, version=99)):
            with self.subTest(old_fingerprint=old_fp):
                value = self.fresh_all()
                new_fp = _test_fingerprint(source_revision='git-def456')
                state.invalidate(value, old_fp, new_fp)
                self.assertEqual(value['fingerprint'], new_fp)
                self.assert_only_stages_unusable(value, set())
                for stage in state.STAGES:
                    self.assertEqual(
                        value['findings']['FIND-001']['stages'][stage]['status'],
                        'PENDING')

        value = self.fresh_all()
        state.invalidate(value, self.fp, self.fp, changed_inputs={'unknown'})
        self.assert_only_stages_unusable(value, set())
        self.assertEqual(value['fingerprint'], self.fp)

    def test_replaying_invalidation_at_the_new_baseline_is_idempotent(self):
        value = self.fresh_all()
        new_fp = _test_fingerprint(static_input_digest='static-v2')
        state.invalidate(
            value, self.fp, new_fp, changed_inputs={'static'})
        partial = copy.deepcopy(value)
        state.invalidate(
            value, self.fp, new_fp, changed_inputs={'static'})
        self.assertEqual(value, partial)

        state.complete_stage(
            value, 'FIND-001', 'static', refs=['static-v2'])
        state.complete_stage(
            value, 'FIND-001', 'judge', refs=['judge-v2'])
        state.complete_stage(
            value, 'FIND-001', 'report', refs=['report-v2'])
        before_replay = copy.deepcopy(value)
        state.invalidate(
            value, self.fp, new_fp, changed_inputs={'static'})
        self.assertEqual(value, before_replay)
        state.invalidate(
            value, self.fp, new_fp, changed_inputs={'unknown'})
        self.assertEqual(value, before_replay)
        self.assert_only_stages_unusable(value, set(state.STAGES))
        state.validate_state(value)

    def test_replay_resets_only_records_stale_against_the_new_baseline(self):
        value = self.fresh_all()
        new_fp = _test_fingerprint(source_revision='git-def456')
        value['fingerprint'] = new_fp
        state.add_finding(value, 'FIND-002')
        for stage in state.STAGES:
            state.complete_stage(
                value, 'FIND-002', stage,
                refs=[f'findings/FIND-002/{stage}/result.json'])
        current_finding = copy.deepcopy(value['findings']['FIND-002'])
        old_history = {
            stage: copy.deepcopy(
                value['findings']['FIND-001']['stages'][stage]['history'])
            for stage in state.STAGES
        }
        state.invalidate(value, self.fp, new_fp)
        self.assertEqual(value['findings']['FIND-002'], current_finding)
        for stage in state.STAGES:
            old = value['findings']['FIND-001']['stages'][stage]
            self.assertEqual(old['status'], 'PENDING')
            self.assertIsNone(old['evidence'])
            self.assertEqual(old['history'][:-1], old_history[stage])
            self.assertEqual(len(old['history']), len(old_history[stage]) + 1)
        state.validate_state(value)

    def test_failed_invalidation_save_rolls_back_fingerprint_and_stages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'state.json'
            value = self.fresh_all()
            state.save(path, value)
            before = copy.deepcopy(value)
            new_fp = _test_fingerprint(static_input_digest='static-v2')
            with mock.patch.object(
                    state, 'save', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    state.invalidate(value, self.fp, new_fp, path=path)
            self.assertEqual(value, before)
            before = copy.deepcopy(value)
            with mock.patch.object(
                    state, 'save', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    state.invalidate_stages(
                        value, {'report'}, fingerprint_value=new_fp,
                        path=path)
            self.assertEqual(value, before)
            self.assertEqual(state.load_state(path), before)

    def test_invalidation_persists_atomically_and_keeps_old_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'state.json'
            value = self.fresh_all()
            state.save(path, value)
            stages = value['findings']['FIND-001']['stages']
            old_static = copy.deepcopy(stages['static']['evidence'])
            dynamic_before = copy.deepcopy(stages['dynamic'])
            new_fp = _test_fingerprint(static_input_digest='static-v2')
            state.invalidate(value, self.fp, new_fp, path=path)
            self.assertEqual(json.loads(path.read_text('utf-8')), value)
            self.assertEqual(state.load_state(path), value)
            self.assertEqual(stages['dynamic'], dynamic_before)
            self.assertEqual(stages['static']['history'][-1], old_static)
            self.assertEqual(sorted(p.name for p in root.iterdir()),
                             ['state.json'])
            self.assertEqual(state.next_actions(value, 'FIND-001'), [
                ('FIND-001', 'static'), ('FIND-001', 'judge'),
                ('FIND-001', 'report')])


if __name__ == '__main__':
    unittest.main()

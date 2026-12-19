"""Process-level tests for ``rtc init``, ``rtc status`` and run storage."""

import hashlib
import json
import os
import re
import tempfile
import unicodedata
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

import policy
import state
from cli_support import (
    SCRIPTS,
    call,
    call_script,
    invoke,
    reply_from,
)


RUN_ID = re.compile(r'^\d{8}-\d{6}(?:-\d+)?$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')


class CliRunsTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.output = self.root / 'output'
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.maxDiff = None

    # -- helpers ---------------------------------------------------------
    def call(self, *args, root=None, code=0, stdin=None):
        return call(self.project if root is None else root, *args,
                    stdin=stdin, code=code, env=self.env)

    def invoke(self, *args, root=None, script=None, timeout=30):
        return invoke(self.project if root is None else root, *args,
                      script=script, timeout=timeout, env=self.env)

    @property
    def default_workspace(self):
        return self.project / '.report-to-crash-verify'

    @staticmethod
    def read_json(path):
        return json.loads(Path(path).read_text('utf-8'))

    @staticmethod
    def write_text(path, text):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def write_config(self, directory, text):
        self.write_text(Path(directory) / 'config.yaml', text)

    def write_user_config(self, text):
        self.write_config(
            self.home / '.report-to-crash-verify' / 'config', text)

    def run_dir(self, reply):
        return Path(reply['data']['run_dir'])

    def latest_path(self, workspace=None):
        return Path(workspace or self.default_workspace) / 'latest.json'

    def latest(self, workspace=None):
        return self.read_json(self.latest_path(workspace))

    def run_ids(self, workspace=None):
        runs = Path(workspace or self.default_workspace) / 'runs'
        if not runs.is_dir():
            return []
        return sorted(path.name for path in runs.iterdir())

    @staticmethod
    def tree_snapshot(root):
        snapshot = {}
        root = Path(root)
        for path in sorted(root.rglob('*')):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[rel] = ('link', os.readlink(path))
            elif path.is_dir():
                snapshot[rel] = ('dir',)
            elif path.is_file():
                snapshot[rel] = (
                    'file',
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    path.stat().st_mtime_ns,
                )
            else:
                snapshot[rel] = ('other',)
        return snapshot

    def failure_script(self, target):
        body = [
            'import sys',
            f'sys.path.insert(0, {str(SCRIPTS)!r})',
            'import rtc',
            'import state',
            '_real_save = state.save',
            'def _failing_save(path, value):',
            '    if str(path).replace("\\\\", "/").endswith('
            f'{("/" + target)!r}):',
            '        raise OSError("injected write failure")',
            '    return _real_save(path, value)',
            'state.save = _failing_save',
            'raise SystemExit(rtc.main(sys.argv[1:]))',
        ]
        script = self.root / f'flaky-{Path(target).stem}.py'
        script.write_text('\n'.join(body) + '\n', encoding='utf-8')
        return script


class InitLayoutTests(CliRunsTestCase):
    def test_init_allocates_unique_timestamp_runs_and_latest_selects_second(self):
        first = self.call('init')
        first_id = first['run_id']
        self.assertTrue(first['success'])
        self.assertRegex(first_id, RUN_ID)
        self.assertEqual(first['data']['run_id'], first_id)
        self.assertEqual(first['errors'], [])
        self.assertEqual(first['warnings'], [])

        workspace = self.default_workspace
        project_root = str(self.project.resolve())
        self.assertEqual(first['data']['source_root'], project_root)
        self.assertEqual(first['data']['workspace_root'],
                         str(workspace.resolve()))
        self.assertEqual(first['data']['project']['root'], project_root)
        self.assertEqual(first['data']['project']['name'], self.project.name)
        self.assertRegex(first['data']['project']['id'], DIGEST)
        self.assertEqual(first['data']['project_id'],
                         first['data']['project']['id'])
        self.assertIsNone(first['data']['version'])
        self.assertEqual(first['data']['version_source'], 'unknown')
        self.assertEqual(first['data']['mode'], 'AUTO')
        self.assertEqual(first['data']['status'], 'PENDING')
        self.assertEqual(first['data']['counts']['findings'], 0)
        self.assertEqual(first['data']['pending'], [])
        self.assertEqual(first['data']['ready'], [])

        run_dir = self.run_dir(first)
        self.assertEqual(
            run_dir, workspace.resolve() / 'runs' / first_id)
        for name in ('input', 'logs', 'findings', 'reports'):
            self.assertTrue((run_dir / name).is_dir())
        for name in ('state.json', 'metadata.json', 'manifest.json',
                     'environment.json', 'config.yaml'):
            self.assertTrue((run_dir / name).is_file())
        self.assertTrue(self.latest_path().is_file())

        state_doc = self.read_json(run_dir / 'state.json')
        metadata = self.read_json(run_dir / 'metadata.json')
        self.assertEqual(set(state_doc),
                         {'version', 'run_id', 'fingerprint', 'findings'})
        self.assertEqual(state_doc['run_id'], first_id)
        self.assertEqual(metadata['run_id'], first_id)
        self.assertEqual(metadata['version'], 1)
        self.assertEqual(metadata['source_root'], project_root)
        self.assertEqual(metadata['workspace_root'], str(workspace.resolve()))
        self.assertEqual(metadata['project'], first['data']['project'])
        self.assertEqual(metadata['mode'], 'AUTO')
        self.assertEqual(metadata['source'], {
            'revision': None, 'revision_source': 'unknown'})
        self.assertEqual(metadata['config'], first['data']['config'])
        self.assertEqual(metadata['config_sources'],
                         first['data']['config_sources'])
        self.assertEqual(metadata['config_sources']['mode'], 'builtin')
        self.assertIn('rtc', metadata['versions'])
        self.assertIn('state', metadata['versions'])

        # The config snapshot is a real, readable YAML document owned by the run.
        snapshot = yaml.safe_load(
            (run_dir / 'config.yaml').read_text('utf-8'))
        self.assertEqual(snapshot, metadata['config'])
        self.assertEqual(snapshot['version'], 1)
        self.assertEqual(snapshot['mode'], 'AUTO')
        self.assertIn('budgets', snapshot)
        self.assertIn('retries', snapshot)

        environment = self.read_json(run_dir / 'environment.json')
        self.assertEqual(environment['version'], 1)
        self.assertIn('python', environment)
        self.assertIn('platform', environment)
        environment_text = json.dumps(environment)
        self.assertNotIn(str(self.home), environment_text)
        if os.environ.get('USER'):
            self.assertNotIn(os.environ['USER'], environment_text)

        first_state_bytes = (run_dir / 'state.json').read_bytes()
        second = self.call('init')
        second_id = second['run_id']
        self.assertNotEqual(first_id, second_id)
        self.assertRegex(second_id, RUN_ID)
        self.assertEqual((run_dir / 'state.json').read_bytes(),
                         first_state_bytes)

        latest = self.latest()
        self.assertEqual(latest['version'], 1)
        self.assertEqual(latest['run_id'], second_id)
        self.assertEqual(latest['projects'][first['data']['project_id']]
                         ['run_id'], second_id)
        self.assertEqual(self.call('status')['run_id'], second_id)
        self.assertEqual(
            self.call('status', '--run', first_id)['run_id'], first_id)
        self.assertEqual(self.call('init')['run_id'] != first_id, True)

    def test_common_options_work_before_the_subcommand(self):
        first = self.call('init')
        run_id = first['run_id']
        for argv in (
            ('status', '--run', run_id),
            ('--run', run_id, 'status'),
        ):
            with self.subTest(argv=argv):
                reply = self.call(*argv)
                self.assertEqual(reply['run_id'], run_id)
                self.assertEqual(reply['data']['run_id'], run_id)

    def test_init_allocates_only_new_runs_and_rejects_an_explicit_run(self):
        reply = self.call(
            'init', '--run', '20990101-000000', code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse(self.default_workspace.exists())

    def test_status_before_init_reports_missing_material_without_creating_files(self):
        workspace = self.default_workspace
        self.assertFalse(workspace.exists())
        reply = self.call('status', code=3)
        self.assertEqual(reply['success'], False)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(reply['run_id'], None)
        self.assertFalse(workspace.exists())

    def test_status_is_read_only_and_reports_state_progress(self):
        reply = self.call('init')
        run_id = reply['run_id']
        workspace = self.default_workspace
        before = self.tree_snapshot(workspace)
        first = self.call('status')
        second = self.call('status')
        self.assertEqual(first['run_id'], run_id)
        self.assertEqual(first['data'], second['data'])
        self.assertEqual(self.tree_snapshot(workspace), before)

        state_path = self.run_dir(reply) / 'state.json'
        state_doc = state.load_state(state_path)
        state.add_finding(state_doc, 'FIND-001', path=state_path)
        after_add = self.call('status')
        data = after_add['data']
        self.assertEqual(after_add['run_id'], run_id)
        self.assertEqual(data['run_id'], run_id)
        self.assertEqual(data['status'], 'PENDING')
        self.assertEqual(data['counts']['findings'], 1)
        self.assertEqual(data['counts']['by_stage']['static']['PENDING'], 1)
        self.assertEqual(data['counts']['by_stage']['judge']['PENDING'], 1)
        self.assertEqual(data['counts']['stage_totals'],
                         {'static': 1, 'dynamic': 1, 'judge': 1, 'report': 1})
        self.assertEqual(
            [item['stage'] for item in data['pending']],
            ['static', 'dynamic', 'judge', 'report'])
        self.assertEqual(
            [item['stage'] for item in data['ready']],
            ['static', 'dynamic'])
        self.assertEqual(data['pending'][0]['finding_id'], 'FIND-001')

        state.begin_stage(state_doc, 'FIND-001', 'static', path=state_path)
        running = self.call('status')['data']
        self.assertEqual(running['status'], 'RUNNING')
        self.assertEqual(running['counts']['by_stage']['static']['RUNNING'], 1)
        self.assertEqual(running['counts']['by_stage']['static']['PENDING'], 0)
        self.assertEqual(
            [item['stage'] for item in running['pending']],
            ['dynamic', 'judge', 'report'])
        self.assertEqual(
            [item['stage'] for item in running['ready']], ['dynamic'])
        self.assertEqual(self.tree_snapshot(workspace)[
            'runs/' + run_id + '/state.json'][1],
            hashlib.sha256(state_path.read_bytes()).hexdigest())

    def test_status_does_not_mutate_and_rejects_corrupt_state(self):
        reply = self.call('init')
        state_path = self.run_dir(reply) / 'state.json'
        doc = self.read_json(state_path)
        doc['version'] = 99
        self.write_text(state_path, json.dumps(doc))
        before = self.tree_snapshot(self.default_workspace)
        bad = self.call('status', code=3)
        self.assertIn(bad['errors'][0]['code'],
                      ('STATE_CONFLICT', 'MISSING_MATERIAL'))
        self.assertNotIn('Traceback', json.dumps(bad))
        self.assertEqual(self.tree_snapshot(self.default_workspace), before)

    def test_project_output_separation_and_output_is_the_workspace_root(self):
        out = self.output
        reply = self.call('init', '--output', str(out))
        run_id = reply['run_id']
        self.assertEqual(reply['data']['source_root'],
                         str(self.project.resolve()))
        self.assertEqual(reply['data']['workspace_root'], str(out.resolve()))
        self.assertTrue((out / 'latest.json').is_file())
        self.assertTrue((out / 'runs' / run_id / 'state.json').is_file())
        self.assertFalse((out / '.report-to-crash-verify').exists())
        self.assertFalse(self.default_workspace.exists())

        # The same explicit workspace can be selected from another cwd, with
        # the public options before or after the subcommand.
        for argv in (
            ('status', '--project', str(self.project),
             '--output', str(out)),
            ('--project', str(self.project), '--output', str(out),
             'status'),
            ('--project', str(self.project), '--output', str(out),
             '--run', run_id, 'status'),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(
                    self.call(*argv, root=self.root)['run_id'], run_id)

        relative = self.call('init', '--output', 'relative-out')
        relative_ws = self.project / 'relative-out'
        self.assertEqual(relative['data']['workspace_root'],
                         str(relative_ws.resolve()))
        self.assertTrue((relative_ws / 'latest.json').is_file())
        self.assertEqual(
            self.call('status', '--output', 'relative-out')['run_id'],
            relative['run_id'])

    def test_workspace_root_equal_or_ancestor_of_source_is_refused(self):
        for target in (self.project, self.root):
            with self.subTest(target=target):
                reply = self.call(
                    'init', '--output', str(target), code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse((self.root / 'latest.json').exists())
        self.assertFalse(self.default_workspace.exists())

        missing = self.root / 'missing-project'
        reply = self.call('init', '--project', str(missing), code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse(missing.exists())

        regular = self.root / 'not-a-directory'
        regular.write_text('x', 'utf-8')
        self.assertEqual(
            self.call('init', '--output', str(regular), code=2)
            ['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(
            self.call('init', '--project', str(regular), code=2)
            ['errors'][0]['code'], 'BAD_ARGUMENTS')
        for argv in (('init', '--project', ''), ('init', '--output', '')):
            with self.subTest(argv=argv):
                reply = self.call(*argv, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse(self.default_workspace.exists())

    def test_symlink_escapes_are_rejected_and_outside_workspace_stays_empty(self):
        with tempfile.TemporaryDirectory() as outside_name:
            outside = Path(outside_name)
            self.default_workspace.symlink_to(outside, target_is_directory=True)
            reply = self.call('init', code=2)
            self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse((outside / 'runs').exists())
            self.assertFalse((outside / 'latest.json').exists())

        # A symlinked managed child directory inside a real workspace escapes.
        project = self.root / 'runs-symlink-project'
        project.mkdir()
        workspace = project / '.report-to-crash-verify'
        workspace.mkdir()
        with tempfile.TemporaryDirectory() as outside_name:
            outside = Path(outside_name)
            (workspace / 'runs').symlink_to(outside, target_is_directory=True)
            reply = call(project, 'init', code=3, env=self.env)
            self.assertIn(reply['errors'][0]['code'],
                          ('STATE_CONFLICT', 'BAD_ARGUMENTS'))
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse((workspace / 'latest.json').exists())

        # A symlinked latest pointer must not be read or overwritten.
        project = self.root / 'latest-symlink-project'
        project.mkdir()
        workspace = project / '.report-to-crash-verify'
        workspace.mkdir()
        with tempfile.TemporaryDirectory() as outside_name:
            outside_file = Path(outside_name) / 'outer-latest.json'
            outside_file.write_text('{"untouched": true}', 'utf-8')
            (workspace / 'latest.json').symlink_to(outside_file)
            reply = call(project, 'init', code=3, env=self.env)
            self.assertIn(reply['errors'][0]['code'],
                          ('STATE_CONFLICT', 'BAD_ARGUMENTS'))
            self.assertEqual(outside_file.read_text('utf-8'),
                             '{"untouched": true}')
            self.assertEqual(
                sorted(path.name for path in workspace.iterdir()),
                ['latest.json', 'runs'])
            self.assertEqual(list((workspace / 'runs').iterdir()), [])

    def test_target_gitignore_is_never_created_or_modified(self):
        gitignore = self.project / '.gitignore'
        original = b'build/\n*.o\n'
        gitignore.write_bytes(original)
        self.call('init')
        self.assertEqual(gitignore.read_bytes(), original)

        other = self.root / 'no-gitignore'
        other.mkdir()
        call(other, 'init', env=self.env)
        self.assertFalse((other / '.gitignore').exists())


class SharedOutputTests(CliRunsTestCase):
    def test_same_named_projects_are_isolated_by_project_digest(self):
        one = self.root / 'one' / 'demo'
        two = self.root / 'two' / 'demo'
        one.mkdir(parents=True)
        two.mkdir(parents=True)
        out = self.root / 'shared-output'

        first = call(one, 'init', '--output', str(out), env=self.env)
        second = call(two, 'init', '--output', str(out), env=self.env)
        self.assertNotEqual(first['run_id'], second['run_id'])
        self.assertEqual(first['data']['project']['name'],
                         second['data']['project']['name'])
        self.assertNotEqual(first['data']['project_id'],
                            second['data']['project_id'])
        self.assertEqual(first['data']['workspace_root'],
                         second['data']['workspace_root'])
        self.assertEqual(
            sorted(path.name for path in (out / 'runs').iterdir()),
            sorted([first['run_id'], second['run_id']]))
        metadata = self.read_json(
            out / 'runs' / first['run_id'] / 'metadata.json')
        self.assertEqual(metadata['project']['root'], str(one.resolve()))
        metadata = self.read_json(
            out / 'runs' / second['run_id'] / 'metadata.json')
        self.assertEqual(metadata['project']['root'], str(two.resolve()))

        self.assertEqual(
            call(one, 'status', '--output', str(out), env=self.env)['run_id'],
            first['run_id'])
        self.assertEqual(
            call(two, 'status', '--output', str(out), env=self.env)['run_id'],
            second['run_id'])

        wrong = call(one, 'status', '--output', str(out),
                     '--run', second['run_id'], code=3, env=self.env)
        self.assertEqual(wrong['errors'][0]['code'], 'STATE_CONFLICT')
        wrong = call(two, 'status', '--output', str(out),
                     '--run', first['run_id'], code=3, env=self.env)
        self.assertEqual(wrong['errors'][0]['code'], 'STATE_CONFLICT')

        third = call(one, 'init', '--output', str(out), env=self.env)
        self.assertEqual(
            call(one, 'status', '--output', str(out), env=self.env)['run_id'],
            third['run_id'])
        self.assertEqual(
            call(two, 'status', '--output', str(out), env=self.env)['run_id'],
            second['run_id'])
        latest = self.latest(out)
        self.assertEqual(set(latest['projects']),
                         {first['data']['project_id'],
                          second['data']['project_id']})

    def test_canonical_project_paths_share_identity_through_a_symlink(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.project, target_is_directory=True)
        first = call(self.project, 'init', env=self.env)
        via_alias = call(alias, 'status', env=self.env)
        self.assertEqual(via_alias['run_id'], first['run_id'])
        self.assertEqual(via_alias['data']['project_id'],
                         first['data']['project_id'])
        self.assertEqual(via_alias['data']['source_root'],
                         str(self.project.resolve()))

    @staticmethod
    def unicode_forms(name='caf\u00e9-project'):
        nfc = unicodedata.normalize('NFC', name)
        nfd = unicodedata.normalize('NFD', name)
        return nfc, nfd

    def test_nfc_and_nfd_spelling_of_one_directory_share_identity(self):
        nfc, nfd = self.unicode_forms()
        parent = self.root / 'unicode-one'
        parent.mkdir()
        created = parent / nfd
        created.mkdir()
        alias = parent / nfc
        if not (alias.exists() and os.path.samefile(created, alias)):
            self.skipTest('filesystem distinguishes NFC and NFD directory names')
        on_disk = next(
            entry for entry in os.listdir(parent)
            if os.path.samefile(parent / entry, created))
        expected_root = str(parent.resolve() / on_disk)
        self.assertEqual(expected_root, str(created.resolve()))

        out = self.root / 'unicode-one-shared'
        first = call(self.root, 'init', '--project', str(created),
                     '--output', str(out), env=self.env)
        self.assertEqual(first['data']['source_root'], expected_root)
        via_alias = call(self.root, 'status', '--project', str(alias),
                         '--output', str(out), env=self.env)
        self.assertEqual(via_alias['run_id'], first['run_id'])
        self.assertEqual(via_alias['data']['project_id'],
                         first['data']['project_id'])
        self.assertEqual(via_alias['data']['source_root'], expected_root)

        alias_init = call(self.root, 'init', '--project', str(alias),
                          '--output', str(out), env=self.env)
        self.assertEqual(alias_init['data']['project_id'],
                         first['data']['project_id'])
        self.assertEqual(alias_init['data']['source_root'], expected_root)
        latest = self.latest(out)
        self.assertEqual(list(latest['projects']),
                         [first['data']['project_id']])
        self.assertEqual(latest['projects'][first['data']['project_id']]
                         ['project_root'], expected_root)
        self.assertEqual(self.read_json(
            out / 'runs' / alias_init['run_id'] / 'metadata.json')
            ['project']['root'], expected_root)
        self.assertEqual(
            call(self.root, 'status', '--project', str(created),
                 '--output', str(out), env=self.env)['run_id'],
            alias_init['run_id'])
        self.assertEqual(
            call(self.root, 'status', '--project', str(alias), '--output',
                 str(out), '--run', first['run_id'],
                 env=self.env)['run_id'], first['run_id'])

    def test_distinct_nfc_and_nfd_directories_do_not_share_identity(self):
        nfc, nfd = self.unicode_forms()
        parent = self.root / 'unicode-two'
        parent.mkdir()
        one = parent / nfc
        two = parent / nfd
        one.mkdir()
        try:
            two.mkdir()
        except FileExistsError:
            self.skipTest('filesystem normalizes NFC and NFD directory names')
        if os.path.samefile(one, two):
            self.skipTest('filesystem normalizes NFC and NFD directory names')

        out = self.root / 'unicode-two-shared'
        first = call(self.root, 'init', '--project', str(one),
                     '--output', str(out), env=self.env)
        second = call(self.root, 'init', '--project', str(two),
                      '--output', str(out), env=self.env)
        self.assertNotEqual(first['data']['project_id'],
                            second['data']['project_id'])
        self.assertNotEqual(first['data']['source_root'],
                            second['data']['source_root'])
        self.assertNotEqual(first['run_id'], second['run_id'])
        self.assertEqual(
            set(self.latest(out)['projects']),
            {first['data']['project_id'], second['data']['project_id']})
        self.assertEqual(
            call(self.root, 'status', '--project', str(one), '--output',
                 str(out), env=self.env)['run_id'], first['run_id'])
        self.assertEqual(
            call(self.root, 'status', '--project', str(two), '--output',
                 str(out), env=self.env)['run_id'], second['run_id'])
        wrong = call(self.root, 'status', '--project', str(one), '--output',
                     str(out), '--run', second['run_id'], code=3,
                     env=self.env)
        self.assertEqual(wrong['errors'][0]['code'], 'STATE_CONFLICT')

    def test_unicode_spelling_of_an_existing_workspace_is_the_same_workspace(self):
        nfc, nfd = self.unicode_forms('caf\u00e9-workspace')
        parent = self.root / 'unicode-workspace-parent'
        parent.mkdir()
        created = parent / nfd
        created.mkdir()
        alias = parent / nfc
        if not (alias.exists() and os.path.samefile(created, alias)):
            self.skipTest('filesystem distinguishes NFC and NFD directory names')
        on_disk = next(
            entry for entry in os.listdir(parent)
            if os.path.samefile(parent / entry, created))
        expected_root = str(parent.resolve() / on_disk)

        first = call(self.root, 'init', '--project', str(self.project),
                     '--output', str(created), env=self.env)
        self.assertEqual(first['data']['workspace_root'], expected_root)
        via_alias = call(
            self.root, 'status', '--project', str(self.project),
            '--output', str(alias), env=self.env)
        self.assertEqual(via_alias['run_id'], first['run_id'])
        self.assertEqual(via_alias['data']['workspace_root'], expected_root)
        again = call(self.root, 'init', '--project', str(self.project),
                     '--output', str(alias), env=self.env)
        self.assertEqual(again['data']['workspace_root'], expected_root)
        self.assertEqual(self.latest(expected_root)['run_id'], again['run_id'])

    def test_deleted_unrelated_project_does_not_block_a_shared_output_status(self):
        keep = self.root / 'keep-project'
        gone = self.root / 'gone-project'
        keep.mkdir()
        gone.mkdir()
        out = self.root / 'shared-with-deleted-project'
        kept = call(keep, 'init', '--output', str(out), env=self.env)
        removed = call(gone, 'init', '--output', str(out), env=self.env)
        import shutil
        shutil.rmtree(gone)

        self.assertEqual(
            call(keep, 'status', '--output', str(out),
                 env=self.env)['run_id'], kept['run_id'])
        self.assertEqual(
            call(keep, 'status', '--output', str(out), '--run',
                 kept['run_id'], env=self.env)['run_id'], kept['run_id'])
        latest = self.latest(out)
        self.assertEqual(
            set(latest['projects']),
            {kept['data']['project_id'], removed['data']['project_id']})


class ConfigTests(CliRunsTestCase):
    def test_config_precedence_user_project_and_explicit_arguments(self):
        self.write_user_config('version: 1\nmode: INTERACTIVE\n')
        user = self.call('init')
        self.assertEqual(user['data']['mode'], 'INTERACTIVE')
        self.assertEqual(user['data']['config_sources']['mode'], 'user')
        self.assertEqual(user['data']['config_sources']['budgets'], 'builtin')
        snapshot = yaml.safe_load(
            (self.run_dir(user) / 'config.yaml').read_text('utf-8'))
        self.assertEqual(snapshot['mode'], 'INTERACTIVE')

        self.write_config(self.default_workspace,
                          'version: 1\nmode: AUTO\n')
        project = self.call('init')
        self.assertEqual(project['data']['mode'], 'AUTO')
        self.assertEqual(project['data']['config_sources']['mode'], 'project')

        explicit = self.call('init', '--mode', 'INTERACTIVE')
        self.assertEqual(explicit['data']['mode'], 'INTERACTIVE')
        self.assertEqual(explicit['data']['config_sources']['mode'],
                         'argument')
        self.assertEqual(explicit['data']['config']['mode'], 'INTERACTIVE')

        minimal = self.call('init', '--mode', 'AUTO')
        self.assertEqual(minimal['data']['mode'], 'AUTO')
        self.assertEqual(minimal['data']['config']['version'], 1)
        self.assertIn('budgets', minimal['data']['config'])
        self.assertIn('retries', minimal['data']['config'])

        # A config at an explicit output root is the project config there.
        out = self.root / 'configured-output'
        self.write_config(out, 'version: 1\nmode: INTERACTIVE\n')
        configured = self.call('init', '--output', str(out))
        self.assertEqual(configured['data']['mode'], 'INTERACTIVE')
        self.assertEqual(configured['data']['config_sources']['mode'],
                         'project')
        self.assertEqual(
            configured['data']['config_files']['project'],
            str((out / 'config.yaml').resolve()))

    def test_budgets_and_retries_are_validated_and_snapshotted(self):
        self.write_config(self.default_workspace, (
            'version: 1\n'
            'mode: INTERACTIVE\n'
            'budgets:\n'
            '  min_duration: 1\n'
            '  coverage_stagnation: 2\n'
            '  max_duration: 10\n'
            '  max_total_duration: 100\n'
            'retries:\n'
            '  parse: 0\n'
            '  agent: 0\n'
            '  schema: 0\n'
            '  build: 0\n'
            '  execution: 0\n'
            '  judge_rounds: 1\n'))
        reply = self.call('init')
        config = reply['data']['config']
        self.assertEqual(config['budgets']['max_duration'], 10)
        self.assertEqual(config['retries']['judge_rounds'], 1)
        snapshot = yaml.safe_load(
            (self.run_dir(reply) / 'config.yaml').read_text('utf-8'))
        self.assertEqual(snapshot, config)
        self.assertEqual(
            policy.load_config(self.run_dir(reply) / 'config.yaml'), config)

    def test_config_snapshot_is_per_run_and_status_uses_the_snapshot(self):
        self.write_config(self.default_workspace,
                          'version: 1\nmode: INTERACTIVE\n')
        first = self.call('init')
        self.write_config(self.default_workspace,
                          'version: 1\nmode: AUTO\n')
        second = self.call('init')
        self.assertEqual(first['data']['mode'], 'INTERACTIVE')
        self.assertEqual(second['data']['mode'], 'AUTO')
        first_metadata = self.read_json(
            self.run_dir(first) / 'metadata.json')
        first_snapshot = yaml.safe_load(
            (self.run_dir(first) / 'config.yaml').read_text('utf-8'))
        self.assertEqual(first_metadata['config']['mode'], 'INTERACTIVE')
        self.assertEqual(first_snapshot['mode'], 'INTERACTIVE')
        self.assertEqual(
            self.call('status', '--run', first['run_id'])['data']['mode'],
            'INTERACTIVE')
        self.assertEqual(self.call('status')['data']['mode'], 'AUTO')
        self.assertNotEqual(
            (self.run_dir(first) / 'config.yaml').read_bytes(),
            (self.run_dir(second) / 'config.yaml').read_bytes())

    def test_invalid_config_is_rejected_without_grants_or_side_effects(self):
        self.write_config(self.default_workspace,
                          'version: 1\nmode: AUTO\n')
        good = self.call('init')
        latest_before = self.latest_path().read_bytes()
        runs_before = self.run_ids()
        bad_documents = (
            'version: 1\nmode: [AUTO\n',
            'version: 1\nmode: AUTO\nmode: INTERACTIVE\n',
            'version: 1\nmode: AUTO\nauthorization: true\n',
            'version: 1\nmode: AUTO\npermissions:\n  host: true\n',
            'version: 1\nmode: AUTO\ncommand: SECRET-COMMAND-XYZ\n',
            'version: 1\nmode: YOLO\n',
            'version: 2\nmode: AUTO\n',
            'mode: AUTO\n',
            'version: 1\nbudgets: 7\n',
            'version: 1\nmode: AUTO\nretries:\n  parse: 1\n',
            '- version\n',
            '',
        )
        for text in bad_documents:
            with self.subTest(config=text):
                self.write_config(self.default_workspace, text)
                proc = self.invoke('init')
                reply = reply_from(proc, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertNotIn('SECRET-COMMAND-XYZ', proc.stdout)
                self.assertNotIn('SECRET-COMMAND-XYZ', proc.stderr)
                self.assertEqual(self.latest_path().read_bytes(),
                                 latest_before)
                self.assertEqual(self.run_ids(), runs_before)
                self.assertEqual(self.call('status')['run_id'], good['run_id'])

        (self.default_workspace / 'config.yaml').unlink()
        recovered = self.call('init')
        self.assertNotEqual(recovered['run_id'], good['run_id'])

    def test_bad_explicit_mode_is_bad_arguments(self):
        reply = self.call('init', '--mode', 'YOLO', code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertFalse(self.default_workspace.exists())


class RunResolutionTests(CliRunsTestCase):
    def test_explicit_invalid_unknown_and_wrong_workspace_runs_never_fall_back(self):
        first = self.call('init')
        second = self.call('init')
        for bad in ('../escape', 'a/b', '..', '', ' ', 'a\\b',
                    'x' * 129, '.hidden'):
            with self.subTest(run_id=bad):
                reply = self.call('status', '--run', bad, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

        unknown = self.call(
            'status', '--run', '20990101-000000', code=3)
        self.assertIn(unknown['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(self.call('status')['run_id'], second['run_id'])

        out = self.root / 'other-workspace'
        default_ids = set(self.run_ids())
        other = self.call('init', '--output', str(out))
        # Run IDs are local to a workspace; choose one that does not collide
        # with a run in the default workspace so only ownership can decide.
        while other['run_id'] in default_ids:
            other = self.call('init', '--output', str(out))
        self.assertNotIn(other['run_id'], default_ids)
        # The default workspace's latest is still one of its own runs and the
        # explicit run from another workspace is unknown here.
        reply = self.call('status', '--run', other['run_id'], code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(self.call('status')['run_id'], second['run_id'])

        # A workspace that does have its own latest must not be used when an
        # explicit, unknown run ID was requested.
        reply = self.call(
            'status', '--output', str(out), '--run',
            '20990101-000001', code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))

    def test_stale_latest_is_a_state_failure_and_explicit_run_still_works(self):
        first = self.call('init')
        second = self.call('init')
        second_dir = self.run_dir(second)
        # Removing the pointed-to run makes the latest pointer stale.
        import shutil
        shutil.rmtree(second_dir)
        before = self.latest_path().read_bytes()
        reply = self.call('status', code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertNotIn(str(second_dir), reply['errors'][0]['message'])
        self.assertEqual(self.latest_path().read_bytes(), before)
        self.assertEqual(
            self.call('status', '--run', first['run_id'])['run_id'],
            first['run_id'])

        self.write_text(self.latest_path(), '{}')
        reply = self.call('status', code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(
            self.call('status', '--run', first['run_id'])['run_id'],
            first['run_id'])
        # A malformed latest is not silently overwritten by init.
        runs_before = self.run_ids()
        reply = self.call('init', code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(self.run_ids(), runs_before)
        self.assertEqual(self.latest_path().read_text('utf-8'), '{}')

        self.latest_path().unlink()
        recovered = self.call('init')
        self.assertEqual(self.call('status')['run_id'], recovered['run_id'])

    def test_missing_latest_does_not_prevent_explicit_older_run(self):
        first = self.call('init')
        self.call('init')
        self.latest_path().unlink()
        reply = self.call('status', code=3)
        self.assertIn(reply['errors'][0]['code'],
                      ('MISSING_MATERIAL', 'STATE_CONFLICT'))
        self.assertEqual(
            self.call('status', '--run', first['run_id'])['run_id'],
            first['run_id'])

    def test_missing_or_null_manifest_is_a_state_conflict(self):
        reply = self.call('init')
        run_id = reply['run_id']
        manifest = self.run_dir(reply) / 'manifest.json'
        original = manifest.read_bytes()
        for label, mutate in (
                ('deleted', lambda: manifest.unlink()),
                ('null', lambda: self.write_text(manifest, 'null\n'))):
            with self.subTest(manifest=label):
                mutate()
                for argv in (('status',), ('status', '--run', run_id)):
                    bad = self.call(*argv, code=3)
                    self.assertEqual(bad['errors'][0]['code'],
                                     'STATE_CONFLICT')
                manifest.write_bytes(original)
        self.assertEqual(self.call('status')['run_id'], run_id)

    def test_missing_or_corrupt_run_config_and_environment_are_conflicts(self):
        reply = self.call('init')
        run_id = reply['run_id']
        run_dir = self.run_dir(reply)
        config_path = run_dir / 'config.yaml'
        environment_path = run_dir / 'environment.json'
        config_original = config_path.read_bytes()
        environment_original = environment_path.read_bytes()
        config_text = config_original.decode('utf-8')
        mismatched = config_text.replace('mode: AUTO', 'mode: INTERACTIVE')
        self.assertNotEqual(mismatched, config_text)
        cases = (
            ('config missing', config_path, None),
            ('config invalid YAML', config_path, 'version: [1\n'),
            ('config mismatches metadata', config_path, mismatched),
            ('environment missing', environment_path, None),
            ('environment invalid JSON', environment_path, '{'),
            ('environment null', environment_path, 'null\n'),
            ('environment wrong shape', environment_path, '{}\n'),
        )
        for label, target, payload in cases:
            with self.subTest(case=label):
                try:
                    if payload is None:
                        target.unlink()
                    else:
                        self.write_text(target, payload)
                    for argv in (('status',), ('status', '--run', run_id)):
                        bad = self.call(*argv, code=3)
                        self.assertEqual(bad['errors'][0]['code'],
                                         'STATE_CONFLICT')
                finally:
                    config_path.write_bytes(config_original)
                    environment_path.write_bytes(environment_original)
        self.assertEqual(self.call('status')['run_id'], run_id)


class StatusSummaryTests(CliRunsTestCase):
    @staticmethod
    def baseline_fingerprint():
        return state.fingerprint(
            input_report_digest='sha256:' + '1' * 64,
            source_revision='git-test',
            working_tree_digest='sha256:' + '2' * 64,
            build_config_digest='sha256:' + '3' * 64,
            environment_digest='sha256:' + '4' * 64,
            skill_version='0.2.0',
            config_version='1',
        )

    def test_report_complete_with_incomplete_findings_is_not_overall_complete(self):
        reply = self.call('init')
        run_id = reply['run_id']
        state_path = self.run_dir(reply) / 'state.json'
        doc = state.new_state(run_id=run_id,
                              fingerprint=self.baseline_fingerprint())
        state.save(state_path, doc)
        state.add_finding(doc, 'FIND-001', path=state_path)
        state.checkpoint(
            doc, 'FIND-001', 'report', 'COMPLETED',
            evidence={'refs': ['reports/FIND-001.md']}, path=state_path)

        data = self.call('status')['data']
        self.assertEqual(
            data['counts']['by_finding']['FIND-001']['status'], 'RUNNING')
        self.assertEqual(data['counts']['findings_by_status']['RUNNING'], 1)
        self.assertEqual(data['counts']['findings_by_status']['COMPLETED'], 0)
        self.assertEqual(data['status'], 'RUNNING')
        self.assertNotEqual(data['status'], 'COMPLETED')

        for stage in ('static', 'dynamic', 'judge', 'report'):
            state.checkpoint(
                doc, 'FIND-001', stage, 'COMPLETED',
                evidence={'refs': [f'{stage}/evidence.json']},
                path=state_path)
        completed = self.call('status')['data']
        self.assertEqual(
            completed['counts']['by_finding']['FIND-001']['status'],
            'COMPLETED')
        self.assertEqual(completed['status'], 'COMPLETED')


class FailureAtomicityTests(CliRunsTestCase):
    def test_save_failures_remove_the_new_run_and_preserve_latest(self):
        first = self.call('init')
        latest_before = self.latest_path().read_bytes()
        runs_before = self.run_ids()
        state_before = (
            self.run_dir(first) / 'state.json').read_bytes()
        for target in ('state.json', 'environment.json', 'metadata.json',
                       'manifest.json', 'latest.json'):
            with self.subTest(target=target):
                script = self.failure_script(target)
                reply = call_script(
                    self.project, script, 'init', code=4, env=self.env)
                self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')
                self.assertEqual(self.latest_path().read_bytes(),
                                 latest_before)
                self.assertEqual(self.run_ids(), runs_before)
                self.assertEqual(
                    (self.run_dir(first) / 'state.json').read_bytes(),
                    state_before)
                self.assertEqual(self.call('status')['run_id'], first['run_id'])

        recovered = self.call('init')
        self.assertNotEqual(recovered['run_id'], first['run_id'])
        self.assertEqual(self.call('status')['run_id'], recovered['run_id'])

    @unittest.skipIf(not hasattr(os, 'geteuid') or os.geteuid() == 0,
                     'requires a non-root POSIX user')
    def test_latest_write_permission_failure_rolls_back_a_real_run(self):
        first = self.call('init')
        workspace = self.default_workspace
        latest_before = self.latest_path().read_bytes()
        runs_before = self.run_ids()
        os.chmod(workspace, 0o500)
        try:
            proc = self.invoke('init')
        finally:
            os.chmod(workspace, 0o755)
        reply = reply_from(proc, code=4)
        self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.latest_path().read_bytes(), latest_before)
        self.assertEqual(self.run_ids(), runs_before)
        self.assertEqual(self.call('status')['run_id'], first['run_id'])
        self.assertEqual(self.call('init')['run_id'] != first['run_id'], True)

    @unittest.skipIf(not hasattr(os, 'geteuid') or os.geteuid() == 0,
                     'requires a non-root POSIX user')
    def test_read_only_workspace_without_runs_is_an_io_error(self):
        workspace = self.default_workspace
        workspace.mkdir()
        os.chmod(workspace, 0o500)
        try:
            proc = self.invoke('init')
        finally:
            os.chmod(workspace, 0o755)
        reply = reply_from(proc, code=4)
        self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')
        self.assertFalse((workspace / 'runs').exists())
        self.assertFalse(self.latest_path().exists())
        self.assertEqual(list(workspace.iterdir()), [])

    def test_failure_after_latest_is_written_keeps_the_referenced_run(self):
        import run_store
        from unittest import mock

        real_save = state.save

        def save_then_fail(path, value):
            result = real_save(path, value)
            if Path(path).name == 'latest.json':
                raise OSError('interrupted after installing the pointer')
            return result

        with mock.patch.object(state, 'save', save_then_fail):
            with self.assertRaises(OSError):
                run_store.initialize_run(
                    project=str(self.project), cwd=str(self.root),
                    environ=self.env)

        latest = self.latest()
        run_id = latest['run_id']
        self.assertEqual(self.run_ids(), [run_id])
        self.assertRegex(run_id, RUN_ID)
        self.assertEqual(latest['projects'][latest['project_id']]['run_id'],
                         run_id)
        self.assertTrue(
            (self.default_workspace / 'runs' / run_id / 'state.json')
            .is_file())
        self.assertEqual(self.call('status')['run_id'], run_id)
        self.assertEqual(
            self.call('status', '--run', run_id)['run_id'], run_id)


class ConcurrencyTests(CliRunsTestCase):
    def test_concurrent_inits_get_unique_run_ids(self):
        def launch(_):
            return self.invoke('init', timeout=60)

        with ThreadPoolExecutor(max_workers=5) as pool:
            processes = list(pool.map(launch, range(5)))
        replies = [reply_from(proc, code=0) for proc in processes]
        run_ids = [reply['run_id'] for reply in replies]
        self.assertEqual(len(run_ids), 5)
        self.assertEqual(len(set(run_ids)), 5)
        for run_id in run_ids:
            self.assertRegex(run_id, RUN_ID)
            self.assertTrue(
                (self.default_workspace / 'runs' / run_id / 'state.json')
                .is_file())
        self.assertIn(self.latest()['run_id'], run_ids)
        self.assertIn(self.call('status')['run_id'], run_ids)

    def test_concurrent_projects_sharing_an_output_keep_both_latest_pointers(self):
        one = self.root / 'one'
        two = self.root / 'two'
        one.mkdir()
        two.mkdir()
        out = self.root / 'shared'

        def launch(pair):
            project, _ = pair
            return call(project, 'init', '--output', str(out),
                        env=self.env, )

        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(
                launch, [(one, i) for i in range(3)] + [(two, i) for i in range(3)]))
        ids_one = [reply['run_id'] for reply in replies[:3]]
        ids_two = [reply['run_id'] for reply in replies[3:]]
        self.assertEqual(len(set(ids_one + ids_two)), 6)
        self.assertIn(
            call(one, 'status', '--output', str(out), env=self.env)['run_id'],
            ids_one)
        self.assertIn(
            call(two, 'status', '--output', str(out), env=self.env)['run_id'],
            ids_two)
        latest = self.latest(out)
        self.assertEqual(set(latest['projects']),
                         {replies[0]['data']['project_id'],
                          replies[3]['data']['project_id']})


class StateWorkspaceHelperTests(CliRunsTestCase):
    def test_create_run_in_workspace_allocates_under_the_explicit_root(self):
        workspace = self.root / 'explicit-workspace'
        workspace.mkdir()
        first = state.create_run_in_workspace(
            workspace, timestamp='20261219-151428')
        second = state.create_run_in_workspace(
            workspace, timestamp='20261219-151428')
        self.assertEqual(
            first['run_dir'],
            str(workspace.resolve() / 'runs' / '20261219-151428'))
        self.assertEqual(second['run_id'], '20261219-151428-1')
        self.assertEqual(first['workspace_root'], str(workspace.resolve()))
        self.assertEqual(first['root'], str(workspace.resolve()))
        self.assertTrue((Path(first['run_dir']) / 'state.json').is_file())
        self.assertFalse(
            (workspace / '.report-to-crash-verify').exists())
        state.validate_state(first['state'])

        with self.assertRaises(ValueError):
            state.create_run_in_workspace(
                workspace, timestamp='../escape')


if __name__ == '__main__':
    unittest.main()

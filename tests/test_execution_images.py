"""Contract tests for read-only source snapshots and image/cache identity.

Everything here is offline: temporary directories, fake clocks/builders,
synthetic catalogs and in-process doubles only.  No Docker client, network
call, socket or external process is used.
"""

import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_plan as ep
import source_snapshot as ss
from tools.controller import images as im


PLATFORM_AMD64 = {'os': 'linux', 'architecture': 'amd64'}
PLATFORM_ARM64 = {'os': 'linux', 'architecture': 'arm64'}
PROJECT_ID = 'a' * 64
SOURCE_SHA256 = 'sha256:' + '1' * 64
SOURCE_SHA256_B = 'sha256:' + '9' * 64
BASE_DIGEST = 'sha256:' + '2' * 64
BASE_DIGEST_B = 'sha256:' + '8' * 64
LOCK_DIGEST = 'sha256:' + '3' * 64
TOOLCHAIN = {'name': 'gcc', 'version': '13.2.0'}
RECIPE_ID = 'ctest-approved-v1'
HEX64 = set('0123456789abcdef')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def is_sha256_digest(value):
    return (isinstance(value, str) and value.startswith('sha256:')
            and len(value) == 71 and set(value[7:]) <= HEX64)


def force_rmtree(path):
    path = Path(path)
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    for directory, dirnames, filenames in os.walk(
            path, topdown=False, followlinks=False):
        for name in filenames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        for name in dirnames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o700)
                except OSError:
                    pass
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    shutil.rmtree(path)


def write_file(path, data=b'x', mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


def tree_state(root):
    """Return relative path -> (type, mode, content digest) for a tree."""
    root = Path(root)
    state = {}
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            candidate = Path(directory) / name
            relative = candidate.relative_to(root).as_posix()
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode):
                state[relative] = ('symlink', None, os.readlink(candidate))
            elif stat.S_ISDIR(info.st_mode):
                state[relative] = ('dir', stat.S_IMODE(info.st_mode), None)
            elif stat.S_ISREG(info.st_mode):
                state[relative] = (
                    'file', stat.S_IMODE(info.st_mode),
                    sha256_hex(candidate.read_bytes()))
            else:
                state[relative] = ('other', stat.S_IMODE(info.st_mode), None)
    return state


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(force_rmtree, self.root)
        self.project = self.root / 'project'
        self.project.mkdir()
        self.workspace = self.project / '.report-to-crash-verify'
        self.workspace.mkdir()
        write_file(self.project / 'README.md', b'# demo\n')
        write_file(self.project / 'src' / 'main.c', b'int main(void) { return 0; }\n')
        write_file(self.project / 'tools' / 'run.sh', b'#!/bin/sh\nexit 0\n', 0o755)

    def snapshot(self, **kwargs):
        kwargs.setdefault('workspace_root', self.workspace)
        return ss.create_snapshot(self.project, **kwargs)

    def test_snapshot_is_deterministic_and_records_path_type_exec_bits_digest(self):
        first = self.snapshot()
        # Reordering directory creation, touching metadata and changing only
        # excluded tool output must not change the snapshot identity.
        write_file(self.workspace / 'runs' / 'r1' / 'state.json', b'{"x":1}')
        os.utime(self.project / 'README.md', (1_700_000_000, 1_700_000_000))
        second = self.snapshot()
        self.assertEqual(first['schema_version'], 1)
        self.assertEqual(first['kind'], 'rtc-source-snapshot')
        self.assertEqual(second, first)
        paths = [entry['path'] for entry in first['entries']]
        self.assertEqual(paths, ['README.md', 'src/main.c', 'tools/run.sh'])
        self.assertEqual(paths, sorted(paths))
        write_file(self.project / 'aaa.txt', b'a')
        write_file(self.project / 'zzz.txt', b'z')
        extended = self.snapshot()
        extended_paths = [entry['path'] for entry in extended['entries']]
        self.assertEqual(extended_paths, ['README.md', 'aaa.txt', 'src/main.c',
                                          'tools/run.sh', 'zzz.txt'])
        self.assertEqual(extended_paths, sorted(extended_paths))
        by_path = {entry['path']: entry for entry in first['entries']}
        main = by_path['src/main.c']
        self.assertEqual(main['type'], 'regular')
        self.assertEqual(main['exec_bits'], 0)
        self.assertEqual(main['size'], len(b'int main(void) { return 0; }\n'))
        self.assertEqual(main['digest'],
                         'sha256:' + sha256_hex(b'int main(void) { return 0; }\n'))
        script = by_path['tools/run.sh']
        self.assertEqual(script['type'], 'regular')
        self.assertEqual(script['exec_bits'], 0o111)
        self.assertEqual(script['digest'], 'sha256:' + sha256_hex(b'#!/bin/sh\nexit 0\n'))
        self.assertTrue(is_sha256_digest(first['source_sha256']))
        self.assertEqual(ss.validate_snapshot(first), first)
        self.assertEqual(ss.snapshot_digest(first), first['source_sha256'])
        # The manifest is an independent JSON-safe copy.
        first['entries'][0]['path'] = 'mutated'
        self.assertEqual(ss.validate_snapshot(second)['entries'][0]['path'], 'README.md')

    def test_snapshot_digest_changes_with_content_and_exec_bit_only(self):
        original = self.snapshot()
        write_file(self.project / 'src' / 'main.c', b'int main(void) { return 1; }\n')
        changed_content = self.snapshot()
        self.assertNotEqual(changed_content['source_sha256'],
                            original['source_sha256'])
        # Same bytes, only the executable bit differs.
        write_file(self.project / 'src' / 'main.c', b'int main(void) { return 0; }\n', 0o755)
        changed_mode = self.snapshot()
        self.assertNotEqual(changed_mode['source_sha256'],
                            original['source_sha256'])
        # Non-executable permission bits (0644 vs 0600) are normalized away.
        write_file(self.project / 'src' / 'main.c', b'int main(void) { return 0; }\n', 0o600)
        self.assertEqual(self.snapshot()['source_sha256'],
                         original['source_sha256'])
        # And changing back restores the exact digest.
        write_file(self.project / 'src' / 'main.c', b'int main(void) { return 0; }\n')
        self.assertEqual(self.snapshot()['source_sha256'],
                         original['source_sha256'])

    def test_excludes_only_actual_workspace_root_not_nested_same_name_source(self):
        nested = self.project / 'src' / '.report-to-crash-verify' / 'keep.c'
        write_file(nested, b'int keep(void) { return 7; }\n')
        write_file(self.workspace / 'runs' / 'r1' / 'state.json', b'{"x":1}')
        write_file(self.workspace / 'config.yaml', b'version: 1\n')
        snapshot = self.snapshot()
        paths = {entry['path'] for entry in snapshot['entries']}
        self.assertIn('src/.report-to-crash-verify/keep.c', paths)
        self.assertNotIn('.report-to-crash-verify/runs/r1/state.json', paths)
        self.assertNotIn('.report-to-crash-verify/config.yaml', paths)

        # With a custom workspace root, only that actual root is excluded; a
        # same-named directory elsewhere (including the default location) is
        # ordinary source.  A sibling whose name merely shares a prefix is
        # also source.
        custom = self.project / 'tool-out'
        custom.mkdir()
        write_file(custom / 'runs' / 'r1' / 'state.json', b'{"tool":true}')
        default_named = self.project / '.report-to-crash-verify' / 'src-note.c'
        write_file(default_named, b'int note(void) { return 0; }\n')
        sibling = self.project / 'tool-out-notes.txt'
        write_file(sibling, b'notes\n')
        custom_snapshot = self.snapshot(workspace_root=custom)
        custom_paths = {entry['path'] for entry in custom_snapshot['entries']}
        self.assertIn('.report-to-crash-verify/src-note.c', custom_paths)
        self.assertIn('tool-out-notes.txt', custom_paths)
        self.assertNotIn('tool-out/runs/r1/state.json', custom_paths)
        # Changing only the excluded workspace does not alter identity.
        digest_before = custom_snapshot['source_sha256']
        write_file(custom / 'runs' / 'r1' / 'state.json', b'{"tool":false}')
        self.assertEqual(self.snapshot(workspace_root=custom)['source_sha256'],
                         digest_before)

        # A workspace outside the project excludes nothing inside it.
        outside = self.root / 'outside-workspace'
        outside.mkdir()
        outside_snapshot = self.snapshot(workspace_root=outside)
        outside_paths = {entry['path'] for entry in outside_snapshot['entries']}
        self.assertIn('src/.report-to-crash-verify/keep.c', outside_paths)
        self.assertIn('.report-to-crash-verify/src-note.c', outside_paths)

    def test_default_workspace_is_project_local_tool_directory(self):
        # Without an explicit workspace_path the conventional project-local
        # tool directory is excluded, but nested same-name source is not.
        tool_file = self.project / '.report-to-crash-verify' / 'runs' / 'r' / 'state.json'
        nested = self.project / 'src' / '.report-to-crash-verify' / 'keep.c'
        write_file(tool_file, b'{"tool":true}')
        write_file(nested, b'int keep(void) { return 1; }\n')
        snapshot = ss.create_snapshot(self.project)
        paths = {entry['path'] for entry in snapshot['entries']}
        self.assertNotIn('.report-to-crash-verify/runs/r/state.json', paths)
        self.assertIn('src/.report-to-crash-verify/keep.c', paths)

    def test_explicit_exclusions_and_allowlist_are_canonical_project_paths(self):
        write_file(self.project / 'secrets' / 'approval.key', b'top-secret')
        write_file(self.project / 'docs' / 'readme.md', b'docs\n')
        snapshot = self.snapshot(exclude_paths=['secrets'])
        paths = {entry['path'] for entry in snapshot['entries']}
        self.assertNotIn('secrets/approval.key', paths)
        self.assertIn('src/main.c', paths)
        self.assertIn('docs/readme.md', paths)

        allowed = self.snapshot(include_paths=['src', 'tools/run.sh'])
        allowed_paths = {entry['path'] for entry in allowed['entries']}
        self.assertEqual(allowed_paths, {'src/main.c', 'tools/run.sh'})
        # Unauthorized material is not even inspected: an unreadable file and
        # a special file under an excluded/unapproved directory are ignored.
        write_file(self.project / 'secrets' / 'locked', b'x', 0o000)
        os.mkfifo(self.project / 'secrets' / 'pipe')
        write_file(self.project / 'other' / 'locked', b'x', 0o000)
        os.mkfifo(self.project / 'other' / 'pipe')
        self.assertEqual(self.snapshot(exclude_paths=['secrets', 'other'])['source_sha256'],
                         snapshot['source_sha256'])
        self.assertEqual(self.snapshot(include_paths=['src', 'tools/run.sh'])['source_sha256'],
                         allowed['source_sha256'])
        for bad in ('../outside', '/abs/path', 'a/../b', 'a\\b', '', '.', 'a/%2e%2e/b'):
            with self.subTest(bad=bad):
                with self.assertRaises(ss.SnapshotError) as caught:
                    self.snapshot(exclude_paths=[bad])
                self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')
                with self.assertRaises(ss.SnapshotError) as caught:
                    self.snapshot(include_paths=[bad])
                self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')

    def test_invalid_project_or_workspace_arguments_are_rejected(self):
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.create_snapshot(self.root / 'missing')
        self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')
        file_path = write_file(self.root / 'plain-file', b'x')
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.create_snapshot(file_path)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')
        # Excluding the project root itself (or an ancestor) would freeze
        # nothing or an arbitrary surrounding directory: fail closed.
        for workspace in (self.project, self.root, self.root.parent):
            with self.subTest(workspace=workspace):
                with self.assertRaises(ss.SnapshotError) as caught:
                    ss.create_snapshot(self.project, workspace_root=workspace)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')

    def test_safe_internal_file_symlink_is_recorded_but_escaping_links_rejected(self):
        (self.project / 'include').mkdir()
        write_file(self.project / 'include' / 'real.h', b'#define X 1\n')
        os.symlink('real.h', self.project / 'include' / 'alias.h')
        snapshot = self.snapshot()
        by_path = {entry['path']: entry for entry in snapshot['entries']}
        link = by_path['include/alias.h']
        self.assertEqual(link, {
            'path': 'include/alias.h', 'type': 'symlink', 'target': 'real.h',
            'digest': 'sha256:' + sha256_hex(b'real.h'),
        })

        outside_file = write_file(self.root / 'outside.c', b'secret\n')
        cases = [
            ('escape-relative', self.project / 'src' / 'leak.c', '../../outside.c'),
            ('escape-absolute', self.project / 'src' / 'abs.c', str(outside_file)),
            ('dangling', self.project / 'src' / 'dangling.c', 'no-such-file.c'),
            ('directory-link', self.project / 'link-dir', 'src'),
            ('into-workspace', self.project / 'src' / 'tool.c',
             '../.report-to-crash-verify/runs/r1/state.json'),
        ]
        write_file(self.workspace / 'runs' / 'r1' / 'state.json', b'{"x":1}')
        for label, link_path, target in cases:
            with self.subTest(label=label):
                os.symlink(target, link_path)
                try:
                    with self.assertRaises(ss.SnapshotError) as caught:
                        self.snapshot()
                    self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSAFE')
                finally:
                    link_path.unlink()

    def test_special_files_are_rejected(self):
        os.mkfifo(self.project / 'src' / 'pipe')
        with self.assertRaises(ss.SnapshotError) as caught:
            self.snapshot()
        self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSAFE')

    def test_unreadable_file_or_directory_is_rejected(self):
        target = write_file(self.project / 'src' / 'private.c', b'secret\n', 0o000)
        try:
            with self.assertRaises(ss.SnapshotError) as caught:
                self.snapshot()
            self.assertEqual(caught.exception.code, 'SNAPSHOT_UNREADABLE')
        finally:
            os.chmod(target, 0o644)
        locked_dir = self.project / 'locked'
        write_file(locked_dir / 'inside.c', b'int x;\n')
        os.chmod(locked_dir, 0o000)
        try:
            with self.assertRaises(ss.SnapshotError) as caught:
                self.snapshot()
            self.assertEqual(caught.exception.code, 'SNAPSHOT_UNREADABLE')
        finally:
            os.chmod(locked_dir, 0o700)

    def test_too_large_file_count_or_total_is_rejected(self):
        with self.assertRaises(ss.SnapshotError) as caught:
            self.snapshot(max_file_bytes=4)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TOO_LARGE')
        sizes = sum(entry.get('size', 0) for entry in self.snapshot()['entries'])
        with self.assertRaises(ss.SnapshotError) as caught:
            self.snapshot(max_total_bytes=sizes - 1)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TOO_LARGE')
        with self.assertRaises(ss.SnapshotError) as caught:
            self.snapshot(max_files=2)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TOO_LARGE')
        # Inclusive boundaries are accepted.
        self.assertEqual(len(self.snapshot(max_files=3)['entries']), 3)
        self.assertEqual(self.snapshot(max_total_bytes=sizes)['entries'],
                         self.snapshot()['entries'])
        for bad in (0, -1, True, '10'):
            with self.subTest(bad=bad):
                with self.assertRaises(ss.SnapshotError) as caught:
                    self.snapshot(max_file_bytes=bad)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')

    def test_file_modified_while_being_read_is_rejected_as_unstable(self):
        target = self.project / 'src' / 'main.c'
        target_inode = os.stat(target).st_ino
        original_os_read = os.read
        triggered = []

        def mutating_read(descriptor, count):
            data = original_os_read(descriptor, count)
            if (not triggered and data
                    and os.fstat(descriptor).st_ino == target_inode):
                triggered.append(True)
                # Change the file while the snapshot is reading it.
                with open(target, 'ab') as handle:
                    handle.write(b'/* changed */\n')
                    handle.flush()
            return data

        with mock.patch.object(ss.os, 'read', side_effect=mutating_read):
            with self.assertRaises(ss.SnapshotError) as caught:
                self.snapshot()
        self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSTABLE')
        self.assertTrue(triggered)
        # No manifest digest is produced for the unstable input.
        self.assertFalse((self.root / 'snapshot.json').exists())

    def test_file_replaced_while_being_read_is_rejected_as_unstable(self):
        target = self.project / 'src' / 'main.c'
        target_inode = os.stat(target).st_ino
        original_os_read = os.read
        triggered = []

        def replacing_read(descriptor, count):
            data = original_os_read(descriptor, count)
            if (not triggered and data
                    and os.fstat(descriptor).st_ino == target_inode):
                triggered.append(True)
                replacement = target.with_name('replacement.c')
                write_file(replacement, b'int replacement(void) { return 2; }\n')
                os.replace(replacement, target)
            return data

        with mock.patch.object(ss.os, 'read', side_effect=replacing_read):
            with self.assertRaises(ss.SnapshotError) as caught:
                self.snapshot()
        self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSTABLE')
        self.assertTrue(triggered)

    def test_unknown_or_forged_digest_is_never_accepted_as_cacheable(self):
        good = self.snapshot()
        self.assertEqual(ss.source_digest(good), good['source_sha256'])
        self.assertIsNone(ss.source_digest(None))
        forged = copy.deepcopy(good)
        forged['entries'] = forged['entries'][:-1]
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.validate_snapshot(forged)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')
        self.assertIsNone(ss.source_digest(forged))
        for unknown in (None, '', 'unbound', 'sha256:' + '0' * 64,
                        'sha256:' + 'g' * 64, '1' * 64):
            candidate = copy.deepcopy(good)
            candidate['source_sha256'] = unknown
            with self.subTest(unknown=unknown):
                with self.assertRaises(ss.SnapshotError):
                    ss.validate_snapshot(candidate)
                self.assertIsNone(ss.source_digest(candidate))
        for field, value in (('kind', 'other'), ('schema_version', True),
                             ('schema_version', 2), ('extra', 1)):
            candidate = copy.deepcopy(good)
            candidate[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ss.SnapshotError) as caught:
                    ss.validate_snapshot(candidate)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')

    def test_persist_creates_read_only_artifact_and_verifies_unchanged(self):
        (self.project / 'include').mkdir()
        write_file(self.project / 'include' / 'real.h', b'#define X 1\n')
        os.symlink('real.h', self.project / 'include' / 'alias.h')
        snapshot = self.snapshot()
        destination = self.root / 'snapshots' / 'artifact-1'
        result = ss.persist_snapshot(
            self.project, snapshot, destination, workspace_root=self.workspace)
        self.assertEqual(result['snapshot_path'], str(destination))
        self.assertEqual(result['source_sha256'], snapshot['source_sha256'])
        self.assertEqual(result['snapshot'], snapshot)
        self.assertTrue(result['created'])
        self.assertTrue(result['verified'])
        self.assertEqual(ss.load_snapshot(destination), snapshot)
        self.assertEqual(
            ss.verify_snapshot(destination,
                               expected_source_sha256=snapshot['source_sha256']),
            snapshot)
        self.assertEqual(
            ss.verify_project_unchanged(
                self.project, snapshot, workspace_root=self.workspace),
            snapshot)
        self.assertEqual(ss.verify_unchanged(
            self.project, snapshot, workspace_root=self.workspace), snapshot)

        # Regular files are read-only (0444), executable files keep their exec
        # bits read-only (0555); directories and the manifest are read-only.
        self.assertEqual(stat.S_IMODE(os.lstat(destination).st_mode), 0o555)
        self.assertEqual(
            stat.S_IMODE(os.lstat(destination / 'src').st_mode), 0o555)
        self.assertEqual(
            stat.S_IMODE(os.lstat(destination / 'src' / 'main.c').st_mode), 0o444)
        self.assertEqual(
            stat.S_IMODE(os.lstat(destination / 'tools' / 'run.sh').st_mode), 0o555)
        self.assertEqual(
            stat.S_IMODE(os.lstat(destination / ss.SNAPSHOT_MANIFEST_NAME).st_mode),
            0o444)
        self.assertEqual((destination / 'src' / 'main.c').read_bytes(),
                         b'int main(void) { return 0; }\n')
        self.assertEqual(os.readlink(destination / 'include' / 'alias.h'), 'real.h')
        with self.assertRaises(PermissionError):
            (destination / 'src' / 'main.c').write_bytes(b'overwrite')

        # A source edit after the snapshot is detected; workspace-only changes
        # are still irrelevant.
        write_file(self.workspace / 'runs' / 'later' / 'state.json', b'{}')
        self.assertEqual(
            ss.verify_project_unchanged(
                self.project, snapshot, workspace_root=self.workspace),
            snapshot)
        write_file(self.project / 'src' / 'main.c', b'changed\n')
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_project_unchanged(
                self.project, snapshot, workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_CHANGED')

    def test_persist_refuses_to_overwrite_and_requires_unchanged_project(self):
        snapshot = self.snapshot()
        destination = self.root / 'artifact'
        ss.persist_snapshot(
            self.project, snapshot, destination, workspace_root=self.workspace)
        before = tree_state(destination)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.persist_snapshot(
                self.project, snapshot, destination, workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_CONFLICT')
        self.assertEqual(tree_state(destination), before)
        self.assertEqual(ss.verify_snapshot(destination), snapshot)

        # A different snapshot never replaces an existing artifact.
        write_file(self.project / 'src' / 'main.c', b'changed\n')
        edited = self.snapshot()
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.persist_snapshot(
                self.project, edited, destination, workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_CONFLICT')
        self.assertEqual(tree_state(destination), before)

        # Trying to persist the stale manifest to a new destination fails
        # without publishing a partial artifact or leaving staging files.
        fresh = self.root / 'artifact-new'
        staging_parent = self.root / 'persist-parent'
        staging_parent.mkdir()
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.persist_snapshot(
                self.project, snapshot, staging_parent / 'target',
                workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_CHANGED')
        self.assertFalse((staging_parent / 'target').exists())
        self.assertEqual(list(staging_parent.iterdir()), [])

    def test_artifact_tampering_missing_extra_manifest_or_expected_digest_detected(self):
        snapshot = self.snapshot()
        destination = self.root / 'artifact'
        ss.persist_snapshot(
            self.project, snapshot, destination, workspace_root=self.workspace)

        def make_copy(name):
            copy_path = self.root / ('copy-' + name)
            shutil.copytree(destination, copy_path, symlinks=True)
            return copy_path

        # Content modified, with read-only modes restored afterwards so only
        # the content digest differs.
        altered = make_copy('content')
        os.chmod(altered / 'src', 0o755)
        os.chmod(altered / 'src' / 'main.c', 0o644)
        (altered / 'src' / 'main.c').write_bytes(b'int evil(void) { return 9; }\n')
        os.chmod(altered / 'src' / 'main.c', 0o444)
        os.chmod(altered / 'src', 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(altered)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Only permission bits changed: the artifact is no longer read-only.
        mode_changed = make_copy('mode')
        os.chmod(mode_changed / 'src' / 'main.c', 0o644)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(mode_changed)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Extra file.
        extra = make_copy('extra')
        os.chmod(extra / 'src', 0o755)
        write_file(extra / 'src' / 'extra.c', b'int extra;\n', 0o444)
        os.chmod(extra / 'src', 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(extra)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Missing file.
        missing = make_copy('missing')
        os.chmod(missing, 0o755)
        (missing / 'README.md').unlink()
        os.chmod(missing, 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(missing)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Manifest edited (even to another structurally valid JSON).
        manifest = make_copy('manifest')
        os.chmod(manifest, 0o755)
        os.chmod(manifest / ss.SNAPSHOT_MANIFEST_NAME, 0o644)
        raw = json.loads(
            (manifest / ss.SNAPSHOT_MANIFEST_NAME).read_text(encoding='utf-8'))
        raw['entries'] = raw['entries'][:-1]
        (manifest / ss.SNAPSHOT_MANIFEST_NAME).write_text(
            json.dumps(raw, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        os.chmod(manifest / ss.SNAPSHOT_MANIFEST_NAME, 0o444)
        os.chmod(manifest, 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(manifest)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Symlink target changed.
        linked = make_copy('symlink')
        os.chmod(linked, 0o755)
        (linked / 'README.md').unlink()
        os.symlink('src/main.c', linked / 'README.md')
        os.chmod(linked, 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(linked)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

        # Caller-pinned expected digest mismatch.
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(destination, expected_source_sha256=SOURCE_SHA256_B)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        # Missing artifact path.
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(self.root / 'no-such-artifact')
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

    def test_root_snapshot_json_is_legitimate_source_not_artifact_manifest(self):
        content = b'{"this": "is project source data, not the snapshot manifest"}\n'
        write_file(self.project / 'snapshot.json', content, 0o644)
        snapshot = self.snapshot()
        by_path = {entry['path']: entry for entry in snapshot['entries']}
        self.assertIn('snapshot.json', by_path)
        self.assertEqual(by_path['snapshot.json']['type'], 'regular')
        self.assertEqual(by_path['snapshot.json']['size'], len(content))
        self.assertEqual(by_path['snapshot.json']['digest'],
                         'sha256:' + sha256_hex(content))
        self.assertNotEqual(ss.SNAPSHOT_MANIFEST_NAME, 'snapshot.json')
        self.assertTrue(ss.SNAPSHOT_MANIFEST_NAME.startswith('.'))

        destination = self.root / 'collision-artifact'
        result = ss.persist_snapshot(
            self.project, snapshot, destination, workspace_root=self.workspace)
        self.assertTrue(result['verified'])
        self.assertEqual(result['snapshot'], snapshot)
        self.assertEqual(ss.load_snapshot(destination), snapshot)
        self.assertEqual(ss.verify_snapshot(
            destination, expected_source_sha256=snapshot['source_sha256']),
            snapshot)
        self.assertEqual((destination / 'snapshot.json').read_bytes(), content)
        self.assertEqual(
            stat.S_IMODE(os.lstat(destination / 'snapshot.json').st_mode), 0o444)
        manifest_path = destination / ss.SNAPSHOT_MANIFEST_NAME
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(manifest_path).st_mode), 0o444)
        # The internal manifest is an artifact of the snapshot and never a
        # source entry.
        self.assertNotIn(ss.SNAPSHOT_MANIFEST_NAME, by_path)

        # Tampering with the legitimate root source file is still detected.
        os.chmod(destination, 0o755)
        os.chmod(destination / 'snapshot.json', 0o644)
        (destination / 'snapshot.json').write_bytes(b'{"tampered": true}\n')
        os.chmod(destination / 'snapshot.json', 0o444)
        os.chmod(destination, 0o555)
        with self.assertRaises(ss.SnapshotError) as caught:
            ss.verify_snapshot(destination)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')

    def test_internal_manifest_name_is_reserved_from_project_source_namespace(self):
        self.assertNotEqual(ss.SNAPSHOT_MANIFEST_NAME, 'snapshot.json')
        reserved = write_file(self.project / ss.SNAPSHOT_MANIFEST_NAME,
                              b'{"looks": "like source"}\n')
        with self.assertRaises(ss.SnapshotError) as caught:
            self.snapshot()
        self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSAFE')
        reserved.unlink()
        self.assertIn('README.md', {entry['path'] for entry in self.snapshot()['entries']})
        # A nested file with the same base name is harmless ordinary source.
        write_file(self.project / 'src' / ss.SNAPSHOT_MANIFEST_NAME, b'nested\n')
        nested = self.snapshot()
        self.assertIn('src/' + ss.SNAPSHOT_MANIFEST_NAME,
                      {entry['path'] for entry in nested['entries']})
        nested_destination = self.root / 'nested-same-name-artifact'
        self.assertTrue(ss.persist_snapshot(
            self.project, nested, nested_destination,
            workspace_root=self.workspace)['verified'])

    def test_persist_rejects_oversized_manifest_before_publish(self):
        snapshot = self.snapshot()
        payload = ss._serialized_snapshot(snapshot)
        self.assertGreater(len(payload), 64)
        staging_parent = self.root / 'bounded-parent'
        staging_parent.mkdir()
        destination = staging_parent / 'artifact'
        with mock.patch.object(ss, 'MANIFEST_LIMIT_BYTES', len(payload) - 1):
            with self.assertRaises(ss.SnapshotError) as caught:
                ss.persist_snapshot(
                    self.project, snapshot, destination,
                    workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TOO_LARGE')
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(list(staging_parent.iterdir()), [])
        # The exact inclusive limit is publishable and verifiable.
        with mock.patch.object(ss, 'MANIFEST_LIMIT_BYTES', len(payload)):
            result = ss.persist_snapshot(
                self.project, snapshot, destination,
                workspace_root=self.workspace)
        self.assertTrue(result['verified'])
        self.assertEqual(ss.verify_snapshot(destination), snapshot)

    def test_persist_rolls_back_published_artifact_on_postpublish_failure(self):
        snapshot = self.snapshot()

        def check_clean(parent):
            self.assertEqual(list(parent.iterdir()), [])

        # Directory fsync fails after the atomic rename.
        parent_sync = self.root / 'sync-fail-parent'
        parent_sync.mkdir()
        destination = parent_sync / 'artifact'
        with mock.patch.object(ss, '_fsync_directory',
                               side_effect=OSError('simulated sync failure')):
            with self.assertRaises(ss.SnapshotError) as caught:
                ss.persist_snapshot(
                    self.project, snapshot, destination,
                    workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_INVALID')
        self.assertFalse(os.path.lexists(destination))
        check_clean(parent_sync)

        # Post-publish verification failure must not leave a published target.
        parent_verify = self.root / 'verify-fail-parent'
        parent_verify.mkdir()
        destination = parent_verify / 'artifact'
        with mock.patch.object(
                ss, 'verify_snapshot',
                side_effect=ss.SnapshotError('SNAPSHOT_TAMPERED',
                                             'simulated verification failure')):
            with self.assertRaises(ss.SnapshotError) as caught:
                ss.persist_snapshot(
                    self.project, snapshot, destination,
                    workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        self.assertFalse(os.path.lexists(destination))
        check_clean(parent_verify)

    def test_verify_requires_read_only_artifact_root_owned_by_verifier(self):
        snapshot = self.snapshot()
        destination = self.root / 'mode-artifact'
        ss.persist_snapshot(
            self.project, snapshot, destination, workspace_root=self.workspace)
        # The published root is owned by the verifier and exactly 0555.
        info = os.lstat(destination)
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o555)
        for mode in (0o755, 0o575, 0o557, 0o777, 0o500, 0o555 | 0o002):
            with self.subTest(mode=oct(mode)):
                os.chmod(destination, mode)
                try:
                    for call in (ss.load_snapshot, ss.verify_snapshot):
                        with self.assertRaises(ss.SnapshotError) as caught:
                            call(destination)
                        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
                finally:
                    os.chmod(destination, 0o555)
        self.assertEqual(ss.verify_snapshot(destination), snapshot)
        # An artifact root owned by another principal is not trusted even
        # when its permission bits happen to look read-only.
        with mock.patch.object(ss.os, 'geteuid', return_value=os.geteuid() + 1):
            for call in (ss.load_snapshot, ss.verify_snapshot):
                with self.assertRaises(ss.SnapshotError) as caught:
                    call(destination)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        self.assertEqual(ss.verify_snapshot(destination), snapshot)

    def test_workspace_symlink_resolution_is_consistent_for_default_and_explicit(self):
        def make_project(name):
            project = self.root / name
            project.mkdir()
            write_file(project / 'main.c', b'int main(void) { return 0; }\n')
            return project

        # Default workspace symlink to an internal tool-state directory: the
        # actual resolved directory is excluded, and the project entry that is
        # a directory symlink is rejected just as with an explicit workspace.
        internal = make_project('internal-link-project')
        write_file(internal / 'tool-state' / 'state.json', b'{"tool": true}')
        os.symlink('tool-state', internal / '.report-to-crash-verify')
        for kwargs in ({}, {'workspace_root': internal / '.report-to-crash-verify'}):
            with self.subTest(kind='internal', kwargs=kwargs):
                with self.assertRaises(ss.SnapshotError) as caught:
                    ss.create_snapshot(internal, **kwargs)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSAFE')

        # Default workspace symlink escaping the project is also rejected,
        # never silently treated as an excluded lexical path.
        external = make_project('external-link-project')
        outside = self.root / 'linked-tool-state'
        write_file(outside / 'secret-state.json', b'{"tool": true}')
        os.symlink(outside, external / '.report-to-crash-verify')
        for kwargs in ({}, {'workspace_root': external / '.report-to-crash-verify'}):
            with self.subTest(kind='external', kwargs=kwargs):
                with self.assertRaises(ss.SnapshotError) as caught:
                    ss.create_snapshot(external, **kwargs)
                self.assertEqual(caught.exception.code, 'SNAPSHOT_UNSAFE')

        # An ordinary real directory continues to work for both spellings.
        regular = make_project('regular-workspace-project')
        workspace = regular / '.report-to-crash-verify'
        write_file(workspace / 'state.json', b'{"tool": true}')
        default_snapshot = ss.create_snapshot(regular)
        explicit_snapshot = ss.create_snapshot(regular, workspace_root=workspace)
        self.assertEqual(default_snapshot, explicit_snapshot)
        self.assertEqual([entry['path'] for entry in default_snapshot['entries']],
                         ['main.c'])


def canonical_digest(value):
    """The Task 1 canonical digest used to compose cache keys."""
    return 'sha256:' + sha256_hex(ep._canonical_bytes(value))


def key_inputs(**overrides):
    values = {
        'base_digest': BASE_DIGEST,
        'platform': dict(PLATFORM_AMD64),
        'toolchain': dict(TOOLCHAIN),
        'lock_digest': LOCK_DIGEST,
        'recipe_id': RECIPE_ID,
        'recipe_version': 1,
        'project_id': PROJECT_ID,
        'source_sha256': SOURCE_SHA256,
        'build_config': {'generator': 'Ninja', 'config': 'Release'},
        'test_ids': ['example-unit', 'example-integration'],
        'profiles': ['standard'],
        'detectors': ['asan'],
        'environment': {'image': 'debian-12', 'network': 'none'},
        'collectors': {'coverage': 'lcov-2.0'},
    }
    values.update(overrides)
    return values


class CacheIdentityKeyTests(unittest.TestCase):
    def test_canonical_keys_are_domain_separated_and_stable_across_order(self):
        first = im.derive_keys(**key_inputs())
        self.assertIsInstance(first, im.CacheKeys)
        for key in (first.image_key, first.build_key, first.test_key):
            self.assertTrue(is_sha256_digest(key), key)
        self.assertEqual(len({first.image_key, first.build_key, first.test_key}), 3)
        self.assertEqual(first.unavailable, ())
        # Reordering semantically-set-like inputs and mapping keys is stable.
        reordered = im.derive_keys(**key_inputs(
            test_ids=['example-integration', 'example-unit'],
            toolchain={'version': '13.2.0', 'name': 'gcc'},
            environment={'network': 'none', 'image': 'debian-12'},
        ))
        self.assertEqual(reordered.image_key, first.image_key)
        self.assertEqual(reordered.build_key, first.build_key)
        self.assertEqual(reordered.test_key, first.test_key)
        # Exact composition uses Task 1's canonical bytes (sorted compact
        # UTF-8 JSON) with domain-separated kind/version labels.
        image_body = {
            'kind': 'rtc-image-cache-key', 'version': 1,
            'base_digest': BASE_DIGEST,
            'platform': PLATFORM_AMD64, 'toolchain': TOOLCHAIN,
            'lock_digest': LOCK_DIGEST, 'recipe_id': RECIPE_ID,
            'recipe_version': 1,
            'dependencies': [],
        }
        self.assertEqual(first.image_key, canonical_digest(image_body))
        build_body = {
            'kind': 'rtc-build-cache-key', 'version': 1,
            'image_key': first.image_key, 'project_id': PROJECT_ID,
            'source_sha256': SOURCE_SHA256,
            'build_config': {'generator': 'Ninja', 'config': 'Release'},
        }
        self.assertEqual(first.build_key, canonical_digest(build_body))
        test_body = {
            'kind': 'rtc-test-cache-key', 'version': 1,
            'build_key': first.build_key,
            'test_ids': ['example-integration', 'example-unit'],
            'profiles': ['standard'], 'detectors': ['asan'],
            'environment': {'image': 'debian-12', 'network': 'none'},
            'collectors': {'coverage': 'lcov-2.0'},
        }
        self.assertEqual(first.test_key, canonical_digest(test_body))

    def test_source_change_alters_build_and_test_keys_but_not_image_key(self):
        first = im.derive_keys(**key_inputs())
        edited = im.derive_keys(**key_inputs(source_sha256=SOURCE_SHA256_B))
        self.assertEqual(first.image_key, edited.image_key)
        self.assertNotEqual(first.build_key, edited.build_key)
        self.assertNotEqual(first.test_key, edited.test_key)
        # Build/test keys are chained to the image key.
        self.assertEqual(im.derive_keys(**key_inputs()).image_key, first.image_key)

    def test_test_profiles_test_sets_detectors_environment_collectors_only_change_test_key(self):
        first = im.derive_keys(**key_inputs())
        variants = [
            {'test_ids': ['example-unit']},
            {'test_ids': ['example-unit', 'example-integration', 'example-regression']},
            {'profiles': ['deep']},
            {'profiles': ['quick', 'standard']},
            {'detectors': ['ubsan']},
            {'environment': {'image': 'debian-12', 'network': 'allowedlist'}},
            {'collectors': {'coverage': 'lcov-2.1'}},
        ]
        for overrides in variants:
            with self.subTest(overrides=overrides):
                changed = im.derive_keys(**key_inputs(**overrides))
                self.assertEqual(changed.image_key, first.image_key)
                self.assertEqual(changed.build_key, first.build_key)
                self.assertNotEqual(changed.test_key, first.test_key)
        # Build configuration and project identity affect build (and thus
        # test) keys but never the image identity.
        for overrides in (
                {'build_config': {'generator': 'Unix Makefiles', 'config': 'Release'}},
                {'build_config': {'generator': 'Ninja', 'config': 'Debug'}},
                {'project_id': 'b' * 64}):
            with self.subTest(overrides=overrides):
                changed = im.derive_keys(**key_inputs(**overrides))
                self.assertEqual(changed.image_key, first.image_key)
                self.assertNotEqual(changed.build_key, first.build_key)
                self.assertNotEqual(changed.test_key, first.test_key)

    def test_platform_toolchain_lock_recipe_or_base_change_invalidates_image_identity(self):
        first = im.derive_keys(**key_inputs())
        variants = [
            {'base_digest': BASE_DIGEST_B},
            {'platform': dict(PLATFORM_ARM64)},
            {'toolchain': {'name': 'gcc', 'version': '14.1.0'}},
            {'toolchain': {'name': 'clang', 'version': '17.0.6'}},
            {'lock_digest': 'sha256:' + '4' * 64},
            {'recipe_version': 2},
            {'recipe_version': '1'},
            {'recipe_id': 'ctest-approved-v2'},
        ]
        for overrides in variants:
            with self.subTest(overrides=overrides):
                changed = im.derive_keys(**key_inputs(**overrides))
                self.assertNotEqual(changed.image_key, first.image_key)
                self.assertNotEqual(changed.build_key, first.build_key)
                self.assertNotEqual(changed.test_key, first.test_key)
                # Source/tests still cannot rescue stale image identity.
                self.assertTrue(all(is_sha256_digest(value) for value in (
                    changed.image_key, changed.build_key, changed.test_key)))

    def test_missing_or_unknown_digests_never_produce_fake_keys(self):
        unknown_digests = (None, '', 'unbound', 'latest', 'sha256:' + 'g' * 64,
                           'sha256:' + '0' * 63, '1' * 64, 123)
        for field in ('base_digest', 'lock_digest'):
            for value in unknown_digests:
                with self.subTest(field=field, value=value):
                    keys = im.derive_keys(**key_inputs(**{field: value}))
                    self.assertIsNone(keys.image_key)
                    self.assertIsNone(keys.build_key)
                    self.assertIsNone(keys.test_key)
                    self.assertTrue(keys.unavailable)
        for value in unknown_digests:
            with self.subTest(source=value):
                keys = im.derive_keys(**key_inputs(source_sha256=value))
                self.assertTrue(is_sha256_digest(keys.image_key))
                self.assertIsNone(keys.build_key)
                self.assertIsNone(keys.test_key)
                self.assertIn('BUILD_SOURCE_DIGEST_UNKNOWN', keys.unavailable)
                self.assertNotIn('IMAGE_BASE_DIGEST_UNKNOWN', keys.unavailable)
        for value in (None, '', 'unbound', 'sha256:' + 'x' * 64, 'A' * 64, 123):
            with self.subTest(project=value):
                keys = im.derive_keys(**key_inputs(project_id=value))
                self.assertTrue(is_sha256_digest(keys.image_key))
                self.assertIsNone(keys.build_key)
                self.assertIsNone(keys.test_key)
                self.assertIn('BUILD_PROJECT_ID_UNKNOWN', keys.unavailable)
        # Explicit None/unknown fields prevent caching instead of silently
        # hashing an empty/default placeholder.
        cases = [
            ({'platform': None}, 'IMAGE_PLATFORM_UNKNOWN'),
            ({'platform': {'os': 'windows', 'architecture': 'amd64'}}, 'IMAGE_PLATFORM_UNKNOWN'),
            ({'platform': {'os': 'linux'}}, 'IMAGE_PLATFORM_UNKNOWN'),
            ({'toolchain': None}, 'IMAGE_TOOLCHAIN_UNKNOWN'),
            ({'toolchain': ''}, 'IMAGE_TOOLCHAIN_UNKNOWN'),
            ({'recipe_version': None}, 'IMAGE_RECIPE_VERSION_UNKNOWN'),
            ({'recipe_version': ''}, 'IMAGE_RECIPE_VERSION_UNKNOWN'),
            ({'recipe_version': True}, 'IMAGE_RECIPE_VERSION_UNKNOWN'),
            ({'build_config': None}, 'BUILD_CONFIG_UNKNOWN'),
        ]
        for overrides, reason in cases:
            with self.subTest(overrides=overrides):
                keys = im.derive_keys(**key_inputs(**overrides))
                self.assertIsNone(keys.image_key if reason.startswith('IMAGE_') else keys.build_key)
                if reason.startswith('IMAGE_'):
                    self.assertIsNone(keys.build_key)
                    self.assertIsNone(keys.test_key)
                else:
                    self.assertTrue(is_sha256_digest(keys.image_key))
                    self.assertIsNone(keys.test_key)
                self.assertIn(reason, keys.unavailable)
        test_cases = [
            ({'test_ids': None}, 'TEST_IDS_UNKNOWN'),
            ({'test_ids': []}, 'TEST_IDS_UNKNOWN'),
            ({'test_ids': ['Bad ID']}, 'TEST_IDS_UNKNOWN'),
            ({'test_ids': ['a', 'a']}, 'TEST_IDS_UNKNOWN'),
            ({'profiles': None}, 'TEST_PROFILES_UNKNOWN'),
            ({'profiles': []}, 'TEST_PROFILES_UNKNOWN'),
            ({'profiles': ['turbo']}, 'TEST_PROFILES_UNKNOWN'),
            ({'detectors': None}, 'TEST_DETECTORS_UNKNOWN'),
            ({'environment': None}, 'TEST_ENVIRONMENT_UNKNOWN'),
            ({'collectors': None}, 'TEST_COLLECTORS_UNKNOWN'),
        ]
        for overrides, reason in test_cases:
            with self.subTest(overrides=overrides):
                keys = im.derive_keys(**key_inputs(**overrides))
                self.assertTrue(is_sha256_digest(keys.image_key))
                self.assertTrue(is_sha256_digest(keys.build_key))
                self.assertIsNone(keys.test_key)
                self.assertIn(reason, keys.unavailable)
        final = im.derive_keys(**key_inputs())
        self.assertEqual(final.as_dict()['image_key'], final.image_key)
        self.assertEqual(final.as_dict()['build_key'], final.build_key)
        self.assertEqual(final.as_dict()['test_key'], final.test_key)
        self.assertEqual(final.as_dict()['unavailable'], [])

    def test_dependency_pins_are_bound_into_image_identity_and_cache_chain(self):
        pins = [
            {'id': 'cmake', 'version': '3.28.3', 'digest': 'sha256:' + 'a' * 64},
            {'id': 'ninja', 'version': '1.11.1', 'digest': 'sha256:' + 'b' * 64},
        ]
        first = im.derive_keys(**key_inputs(dependencies=pins))
        self.assertTrue(is_sha256_digest(first.image_key))
        self.assertTrue(is_sha256_digest(first.build_key))
        self.assertTrue(is_sha256_digest(first.test_key))
        variants = [
            [dict(pins[0], version='3.29.1'), pins[1]],
            [dict(pins[0], digest='sha256:' + 'c' * 64), pins[1]],
            [dict(pins[0], id='cmake-ng'), pins[1]],
            pins + [{'id': 'ninja-extra', 'version': '1.12.0',
                     'digest': 'sha256:' + 'd' * 64}],
            [pins[1]],
        ]
        for changed in variants:
            with self.subTest(changed=changed):
                other = im.derive_keys(**key_inputs(dependencies=changed))
                self.assertNotEqual(other.image_key, first.image_key)
                self.assertNotEqual(other.build_key, first.build_key)
                self.assertNotEqual(other.test_key, first.test_key)
        # Pin order is canonicalized by dependency id.
        self.assertEqual(
            im.derive_keys(**key_inputs(dependencies=list(reversed(pins)))),
            first)
        for invalid in (
                'unbound', [None], [{'id': 'cmake'}],
                [{'id': 'cmake', 'version': '', 'digest': 'sha256:' + 'a' * 64}],
                [{'id': 'cmake', 'version': '1.0', 'digest': 'latest'}],
                [dict(pins[0]), dict(pins[0])],
                [dict(pins[0], extra=True)]):
            with self.subTest(invalid=invalid):
                keys = im.derive_keys(**key_inputs(dependencies=invalid))
                self.assertIsNone(keys.image_key)
                self.assertIsNone(keys.build_key)
                self.assertIsNone(keys.test_key)
                self.assertIn('IMAGE_DEPENDENCIES_UNKNOWN', keys.unavailable)

    def test_optional_key_metadata_and_toolchain_reject_placeholders(self):
        placeholder_lists = [
            '', '   ', 'unbound', 'UNBOUND', 'unknown', [], {},
            ['unbound'], ['unknown'], [''], ['ok', 'unknown'], {'asan': ''},
            {'asan': 'unbound'}, {'asan': None}, {'': 'asan'},
        ]
        for field, reason in (
                ('detectors', 'TEST_DETECTORS_UNKNOWN'),
                ('environment', 'TEST_ENVIRONMENT_UNKNOWN'),
                ('collectors', 'TEST_COLLECTORS_UNKNOWN')):
            for value in placeholder_lists:
                with self.subTest(field=field, value=value):
                    keys = im.derive_keys(**key_inputs(**{field: value}))
                    self.assertTrue(is_sha256_digest(keys.image_key))
                    self.assertTrue(is_sha256_digest(keys.build_key))
                    self.assertIsNone(keys.test_key)
                    self.assertIn(reason, keys.unavailable)
        for value in (False, True, 0, '', '   ', 'unbound', 'unknown', {}, [],
                      {'generator': ''}, {'generator': 'unbound'},
                      {'generator': None}, ['Ninja']):
            with self.subTest(build_config=value):
                keys = im.derive_keys(**key_inputs(build_config=value))
                self.assertTrue(is_sha256_digest(keys.image_key))
                self.assertIsNone(keys.build_key)
                self.assertIsNone(keys.test_key)
                self.assertIn('BUILD_CONFIG_UNKNOWN', keys.unavailable)
        for value in (
                {'name': 'gcc'}, {'version': '13.2.0'}, {},
                {'name': 'gcc', 'version': ''},
                {'name': 'gcc', 'version': 'unbound'},
                {'name': 'unbound', 'version': '13.2.0'},
                {'name': 'gcc', 'version': '13.2.0', 'extra': True},
                ['gcc', '13.2.0'], 'gcc', 'unbound', False):
            with self.subTest(toolchain=value):
                keys = im.derive_keys(**key_inputs(toolchain=value))
                self.assertIsNone(keys.image_key)
                self.assertIsNone(keys.build_key)
                self.assertIsNone(keys.test_key)
                self.assertIn('IMAGE_TOOLCHAIN_UNKNOWN', keys.unavailable)
        # Legitimate non-placeholder metadata values remain cacheable.
        valid = im.derive_keys(**key_inputs(
            detectors={'asan': '18.1.0', 'ubsan': True},
            environment={'image': 'debian-12', 'network': 'none'},
            collectors={'coverage': {'tool': 'lcov', 'version': '2.0'}},
            build_config={'generator': 'Ninja', 'config': 'Release'},
            toolchain={'name': 'gcc', 'version': '13.2.0'}))
        self.assertTrue(is_sha256_digest(valid.test_key))


BASE_ID = 'rtc-cpp-base-v1-amd64'
BASE_ID_ARM64 = 'rtc-cpp-base-v1-arm64'


class FakeBuilder:
    """Offline test double for the trusted controller-side builder backend."""

    def __init__(self, layer=b'approved-extension-layer-v1', error=None):
        self.layer = layer
        self.error = error
        self.calls = []

    def build_extension(self, *, request, recipe, base):
        self.calls.append({
            'request': copy.deepcopy(request),
            'recipe': copy.deepcopy(recipe),
            'base': copy.deepcopy(base),
        })
        if self.error is not None:
            raise self.error
        return self.layer


class ImageCatalogAndPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(force_rmtree, self.root)
        self.catalog = im.load_catalog()
        self.store = im.LocalImageStore(self.root / 'image-store')
        self.request = im.build_prepare_request(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)

    def make_store(self, name='other-store'):
        return im.LocalImageStore(self.root / name)

    def install_base(self, store=None, base_id=BASE_ID):
        store = self.store if store is None else store
        return store.install_base(self.catalog, base_id)

    def test_bundled_catalog_pins_clean_base_and_extension_recipes(self):
        catalog = self.catalog
        self.assertEqual(set(catalog), {
            'schema_version', 'catalog_version', 'bases', 'recipes'})
        self.assertEqual(catalog['schema_version'], 1)
        self.assertEqual(catalog['catalog_version'], 1)
        bases = {base['id']: base for base in catalog['bases']}
        self.assertEqual(set(bases), {BASE_ID, BASE_ID_ARM64})
        for base in bases.values():
            self.assertEqual(set(base), {
                'id', 'platform', 'digest', 'toolchain', 'lock_digest',
                'recipe_version'})
            self.assertTrue(is_sha256_digest(base['digest']))
            self.assertTrue(is_sha256_digest(base['lock_digest']))
            self.assertIn(base['platform'], (PLATFORM_AMD64, PLATFORM_ARM64))
            self.assertEqual(set(base['toolchain']), {'name', 'version'})
        recipes = {(item['id'], item['platform']['architecture']): item
                   for item in catalog['recipes']}
        self.assertEqual(set(recipes), {
            (RECIPE_ID, 'amd64'), (RECIPE_ID, 'arm64')})
        for (recipe_id, arch), recipe in recipes.items():
            self.assertEqual(set(recipe), {
                'id', 'version', 'base_id', 'platform', 'lock_digest',
                'allowed_sources', 'dependencies'})
            self.assertEqual(recipe_id, RECIPE_ID)
            self.assertEqual(recipe['version'], 1)
            self.assertEqual(recipe['platform'], {
                'os': 'linux', 'architecture': arch})
            base = bases[recipe['base_id']]
            self.assertEqual(base['platform'], recipe['platform'])
            self.assertTrue(is_sha256_digest(recipe['lock_digest']))
            self.assertEqual(recipe['allowed_sources'],
                             sorted(set(recipe['allowed_sources'])))
            self.assertEqual(recipe['allowed_sources'],
                             ['cmake.org', 'deb.debian.org'])
            self.assertEqual([dep['id'] for dep in recipe['dependencies']],
                             ['cmake', 'ninja'])
            for dep in recipe['dependencies']:
                self.assertEqual(set(dep), {'id', 'version', 'digest'})
                self.assertTrue(is_sha256_digest(dep['digest']))
        # Pure data: no executable build instructions or project Dockerfile.
        def keys(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield key
                    yield from keys(item)
            elif isinstance(value, list):
                for item in value:
                    yield from keys(item)
        for forbidden in ('dockerfile', 'command', 'commands', 'run', 'entrypoint',
                          'script', 'network_mode', 'privileged', 'mounts'):
            self.assertNotIn(forbidden, set(keys(catalog)))
        # Validation returns a fresh, canonical copy; digest is deterministic.
        normalized = im.validate_catalog(catalog)
        self.assertEqual(normalized, catalog)
        self.assertEqual(im.validate_catalog(normalized), normalized)
        self.assertTrue(is_sha256_digest(im.catalog_digest(normalized)))
        normalized['recipes'][0]['allowed_sources'].append('evil.example')
        self.assertEqual(im.load_catalog(), catalog)

    def test_catalog_validation_rejects_unknown_fields_unpinned_or_inconsistent_data(self):
        def mutated(callback):
            candidate = copy.deepcopy(self.catalog)
            callback(candidate)
            return candidate

        mutations = [
            lambda c: c.__setitem__('extra', True),
            lambda c: c.__setitem__('schema_version', True),
            lambda c: c.__setitem__('catalog_version', 0),
            lambda c: c['bases'][0].__setitem__('extra', 1),
            lambda c: c['bases'][0].__setitem__('digest', 'unbound'),
            lambda c: c['bases'][0].__setitem__('digest', None),
            lambda c: c['bases'][0].__setitem__('lock_digest', 'sha256:latest'),
            lambda c: c['bases'][0].__setitem__('recipe_version', True),
            lambda c: c['bases'][0]['platform'].__setitem__('architecture', 'riscv64'),
            lambda c: c['bases'][0]['toolchain'].__setitem__('version', ''),
            lambda c: c['bases'].append(copy.deepcopy(c['bases'][0])),
            lambda c: c['recipes'][0].__setitem__('extra', 1),
            lambda c: c['recipes'][0].__setitem__('base_id', 'missing-base'),
            lambda c: c['recipes'][0].__setitem__('lock_digest', None),
            lambda c: c['recipes'][0].__setitem__('lock_digest', 'unbound'),
            lambda c: c['recipes'][0].__setitem__('version', 0),
            lambda c: c['recipes'][0].__setitem__('version', True),
            lambda c: c['recipes'][0]['platform'].__setitem__('architecture', 'arm64'),
            lambda c: c['recipes'][0].__setitem__('allowed_sources', []),
            lambda c: c['recipes'][0].__setitem__('allowed_sources', ['https://evil.example']),
            lambda c: c['recipes'][0].__setitem__('allowed_sources', ['cmake.org', 'cmake.org']),
            lambda c: c['recipes'][0]['dependencies'].append(
                copy.deepcopy(c['recipes'][0]['dependencies'][0])),
            lambda c: c['recipes'][0]['dependencies'][0].__setitem__('digest', 'latest'),
            lambda c: c['recipes'][0]['dependencies'][0].__setitem__('extra', 1),
            lambda c: c['recipes'][0]['dependencies'][0].pop('digest'),
            lambda c: c['recipes'].append(copy.deepcopy(c['recipes'][0])),
            lambda c: c['recipes'].clear(),
            lambda c: c['bases'].clear(),
        ]
        for index, callback in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(im.ImageError) as caught:
                    im.validate_catalog(mutated(callback))
                self.assertEqual(caught.exception.code, 'IMAGE_CATALOG_INVALID')
        self.assertEqual(self.catalog, im.load_catalog())

    def test_resolve_recipe_builds_image_identity_independently_of_source_and_tests(self):
        resolved = im.resolve_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        base = next(item for item in self.catalog['bases']
                    if item['id'] == BASE_ID)
        recipe = next(item for item in self.catalog['recipes']
                      if item['id'] == RECIPE_ID
                      and item['platform'] == PLATFORM_AMD64)
        self.assertEqual(resolved['recipe_id'], RECIPE_ID)
        self.assertEqual(resolved['recipe_version'], 1)
        self.assertEqual(resolved['base_id'], BASE_ID)
        self.assertEqual(resolved['base_digest'], base['digest'])
        self.assertEqual(resolved['platform'], PLATFORM_AMD64)
        self.assertEqual(resolved['toolchain'], base['toolchain'])
        self.assertEqual(resolved['lock_digest'], recipe['lock_digest'])
        self.assertEqual(resolved['allowed_sources'], recipe['allowed_sources'])
        self.assertEqual(resolved['dependencies'], recipe['dependencies'])
        expected_key = im.derive_keys(
            base_digest=base['digest'], platform=base['platform'],
            toolchain=base['toolchain'], lock_digest=recipe['lock_digest'],
            recipe_id=RECIPE_ID, recipe_version=recipe['version'],
            dependencies=recipe['dependencies'],
            project_id=PROJECT_ID, source_sha256=SOURCE_SHA256,
            build_config={'generator': 'Ninja'},
            test_ids=['example-unit'], profiles=['standard'],
            detectors=['asan'], environment={'network': 'none'},
            collectors={'coverage': 'lcov'}).image_key
        self.assertEqual(resolved['image_key'], expected_key)
        # Source, project, build config and test choices never enter it.
        other = im.derive_keys(
            base_digest=base['digest'], platform=base['platform'],
            toolchain=base['toolchain'], lock_digest=recipe['lock_digest'],
            recipe_id=RECIPE_ID, recipe_version=recipe['version'],
            dependencies=recipe['dependencies'],
            project_id='b' * 64, source_sha256=SOURCE_SHA256_B,
            build_config={'generator': 'Unix Makefiles'},
            test_ids=['example-integration'], profiles=['deep'],
            detectors=['ubsan'], environment={'network': 'allowlist'},
            collectors={'coverage': 'gcov'})
        self.assertEqual(other.image_key, resolved['image_key'])
        self.assertNotEqual(other.build_key, expected_key)
        # Select the arm64 variant only by explicit platform.
        arm64 = im.resolve_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_ARM64)
        self.assertEqual(arm64['platform'], PLATFORM_ARM64)
        self.assertNotEqual(arm64['image_key'], resolved['image_key'])
        for recipe_id, platform in (
                (RECIPE_ID, None), ('unapproved-recipe', PLATFORM_AMD64),
                (RECIPE_ID, {'os': 'linux', 'architecture': 'riscv64'}),
                (RECIPE_ID, {'os': 'windows', 'architecture': 'amd64'})):
            with self.subTest(recipe_id=recipe_id, platform=platform):
                with self.assertRaises(im.ImageError) as caught:
                    im.resolve_recipe(self.catalog, recipe_id=recipe_id,
                                      platform=platform)
                self.assertEqual(caught.exception.code,
                                 'IMAGE_RECIPE_UNAVAILABLE')
        # Catalog identity changes resolve to a different image key.
        def resolved_key(callback, recipe_id=RECIPE_ID):
            candidate = copy.deepcopy(self.catalog)
            callback(candidate)
            return im.resolve_recipe(
                candidate, recipe_id=recipe_id,
                platform=PLATFORM_AMD64)['image_key']

        variants = [
            (lambda c: c['recipes'][0].__setitem__('version', 2), RECIPE_ID),
            (lambda c: c['recipes'][0].__setitem__('lock_digest', 'sha256:' + '7' * 64), RECIPE_ID),
            (lambda c: c['bases'][0]['toolchain'].__setitem__('version', '14.1.0'), RECIPE_ID),
            (lambda c: c['bases'][0].__setitem__('digest', BASE_DIGEST_B), RECIPE_ID),
            (lambda c: [item.__setitem__('id', 'ctest-approved-v2') for item in c['recipes']], 'ctest-approved-v2'),
            (lambda c: c['recipes'][0].__setitem__('allowed_sources', ['cmake.org']), RECIPE_ID),
        ]
        for index, (callback, recipe_id) in enumerate(variants):
            with self.subTest(index=index):
                if index == 5:
                    # Allowed sources do not change image identity: only the
                    # locked dependency/recipe inputs do.
                    self.assertEqual(resolved_key(callback, recipe_id), resolved['image_key'])
                else:
                    self.assertNotEqual(resolved_key(callback, recipe_id), resolved['image_key'])

    def test_prepare_request_is_closed_whitelisted_and_never_self_approved(self):
        request = self.request
        resolved = im.resolve_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(set(request), {
            'schema_version', 'kind', 'level', 'recipe_id', 'recipe_version',
            'base_id', 'base_digest', 'platform', 'toolchain', 'lock_digest',
            'image_key', 'sources', 'dependencies', 'approval'})
        self.assertEqual(request['schema_version'], 1)
        self.assertEqual(request['kind'], 'rtc-image-prepare-request')
        self.assertEqual(request['level'], 'L2')
        self.assertEqual(request['recipe_id'], RECIPE_ID)
        self.assertEqual(request['recipe_version'], 1)
        self.assertEqual(request['image_key'], resolved['image_key'])
        self.assertEqual(request['base_digest'], resolved['base_digest'])
        self.assertEqual(request['sources'], ['cmake.org', 'deb.debian.org'])
        self.assertEqual(request['dependencies'], ['cmake', 'ninja'])
        self.assertEqual(request['approval'], {
            'required': True, 'status': 'NOT_REQUESTED', 'level': 'L2'})
        again = im.build_prepare_request(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(again, request)
        self.assertEqual(im.prepare_request_digest(again),
                         im.prepare_request_digest(request))
        self.assertEqual(im.validate_prepare_request(request), request)
        self.assertEqual(im.validate_prepare_request(request,
                                                    catalog=self.catalog), request)
        subset = im.build_prepare_request(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64,
            sources=['deb.debian.org'], dependencies=['cmake'])
        self.assertEqual(subset['sources'], ['deb.debian.org'])
        self.assertEqual(subset['dependencies'], ['cmake'])
        self.assertEqual(subset['image_key'], request['image_key'])
        self.assertNotEqual(im.prepare_request_digest(subset),
                            im.prepare_request_digest(request))
        offline_subset = im.build_prepare_request(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64,
            sources=[], dependencies=[])
        self.assertEqual(offline_subset['sources'], [])
        self.assertEqual(offline_subset['dependencies'], [])
        # Non-approved recipe, sources and dependency IDs never enter a request.
        for kwargs, code in (
                ({'sources': ['evil.example']}, 'IMAGE_SOURCE_NOT_ALLOWED'),
                ({'sources': ['cmake.org', 'evil.example']}, 'IMAGE_SOURCE_NOT_ALLOWED'),
                ({'sources': ['https://cmake.org']}, 'IMAGE_SOURCE_NOT_ALLOWED'),
                ({'dependencies': ['curl']}, 'IMAGE_DEPENDENCY_NOT_ALLOWED'),
                ({'dependencies': ['cmake', 'curl']}, 'IMAGE_DEPENDENCY_NOT_ALLOWED'),
                ({'sources': 'cmake.org'}, 'IMAGE_PREPARE_INVALID'),
                ({'dependencies': 'cmake'}, 'IMAGE_PREPARE_INVALID'),
                ({'sources': ['cmake.org', 'cmake.org']}, 'IMAGE_PREPARE_INVALID'),
                ({'dependencies': ['cmake', 'cmake']}, 'IMAGE_PREPARE_INVALID')):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(im.ImageError) as caught:
                    im.build_prepare_request(
                        self.catalog, recipe_id=RECIPE_ID,
                        platform=PLATFORM_AMD64, **kwargs)
                self.assertEqual(caught.exception.code, code)
        with self.assertRaises(im.ImageError) as caught:
            im.build_prepare_request(
                self.catalog, recipe_id='unapproved-recipe',
                platform=PLATFORM_AMD64)
        self.assertEqual(caught.exception.code, 'IMAGE_RECIPE_UNAVAILABLE')

        def mutated(callback):
            candidate = copy.deepcopy(request)
            callback(candidate)
            return candidate

        bad_requests = [
            lambda r: r.__setitem__('dockerfile', 'FROM scratch'),
            lambda r: r.__setitem__('command', 'apt-get install'),
            lambda r: r.__setitem__('project_root', '/home/user/project'),
            lambda r: r.__setitem__('approved', True),
            lambda r: r.__setitem__('level', 'L1'),
            lambda r: r.__setitem__('kind', 'other'),
            lambda r: r.__setitem__('schema_version', 2),
            lambda r: r['approval'].__setitem__('status', 'APPROVED'),
            lambda r: r['approval'].__setitem__('required', False),
            lambda r: r['approval'].__setitem__('extra', True),
            lambda r: r.__setitem__('approval', None),
            lambda r: r.__setitem__('sources', ['evil.example']),
            lambda r: r.__setitem__('dependencies', ['curl']),
            lambda r: r.__setitem__('sources', ['deb.debian.org', 'cmake.org']),
            lambda r: r.__setitem__('dependencies', ['ninja', 'cmake']),
            lambda r: r.__setitem__('base_digest', BASE_DIGEST_B),
            lambda r: r.__setitem__('lock_digest', 'sha256:' + '6' * 64),
            lambda r: r['toolchain'].__setitem__('version', '14.1.0'),
            lambda r: r.__setitem__('recipe_version', 2),
            lambda r: r.__setitem__('recipe_id', 'other-recipe'),
            lambda r: r.__setitem__('image_key', 'sha256:' + '5' * 64),
        ]
        for index, callback in enumerate(bad_requests):
            with self.subTest(index=index):
                with self.assertRaises(im.ImageError):
                    im.validate_prepare_request(
                        mutated(callback), catalog=self.catalog)
        copy_of_request = copy.deepcopy(request)
        normalized = im.validate_prepare_request(copy_of_request,
                                                 catalog=self.catalog)
        normalized['sources'].append('mutated.example')
        self.assertEqual(copy_of_request, request)

    def test_trusted_local_lookup_is_unavailable_until_verified_install(self):
        resolved = im.resolve_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        missing = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(missing['status'], 'UNAVAILABLE')
        self.assertIsNone(missing['digest'])
        self.assertIsNone(missing['record'])
        self.assertEqual(missing['image_key'], resolved['image_key'])
        self.assertEqual(
            im.lookup_local(self.store, self.catalog, recipe_id=RECIPE_ID,
                            platform=PLATFORM_AMD64)['status'], 'UNAVAILABLE')
        # Trusted local lookup never creates a store or fetches anything.
        self.assertFalse(self.store.root.exists())
        self.assertFalse(self.store.images_dir.exists())
        missing_base = self.store.lookup_base(self.catalog, BASE_ID)
        self.assertEqual(missing_base['status'], 'UNAVAILABLE')
        self.assertIsNone(missing_base['digest'])
        self.assertFalse(self.store.root.exists())

        installed = self.install_base()
        base = next(item for item in self.catalog['bases']
                    if item['id'] == BASE_ID)
        self.assertTrue(installed['created'])
        self.assertEqual(installed['digest'], base['digest'])
        self.assertEqual(installed['record']['role'], 'base')
        again = self.install_base()
        self.assertFalse(again['created'])
        self.assertEqual(again['digest'], base['digest'])
        base_lookup = self.store.lookup_base(self.catalog, BASE_ID)
        self.assertEqual(base_lookup['status'], 'AVAILABLE')
        self.assertEqual(base_lookup['digest'], base['digest'])
        self.assertEqual(base_lookup['record']['role'], 'base')
        self.assertEqual(base_lookup['record']['layers'][0]['kind'], 'base')
        # A base layer alone is not an extension image.
        pending = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(pending['status'], 'UNAVAILABLE')
        self.assertIsNone(pending['digest'])

        # A directory named like the key/digest without a verifiable record is
        # never trusted as an image or given a fabricated digest.
        spoof = self.make_store('spoof-store')
        directory = spoof.images_dir / resolved['image_key'][7:]
        directory.mkdir(parents=True)
        (directory / 'record.json').write_text(
            json.dumps({'digest': 'sha256:' + '4' * 64}), encoding='utf-8')
        fake_result = spoof.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(fake_result['status'], 'CACHE_CORRUPT')
        self.assertIsNone(fake_result['digest'])
        self.assertIsNone(fake_result['record'])

    def test_prepare_extension_builds_new_image_reuses_cache_and_shares_across_source(self):
        self.install_base()
        builder = FakeBuilder(b'approved-extension-layer-v1')
        result = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=builder)
        self.assertEqual(result['status'], 'PREPARED')
        self.assertTrue(result['built'])
        self.assertTrue(result['cache_written'])
        self.assertTrue(is_sha256_digest(result['digest']))
        self.assertEqual(result['image_key'], self.request['image_key'])
        self.assertIsNone(result['reason'])
        self.assertEqual(len(builder.calls), 1)
        call = builder.calls[0]
        self.assertEqual(call['request'], self.request)
        self.assertEqual(call['recipe']['recipe_id'], RECIPE_ID)
        self.assertEqual(call['base']['role'], 'base')
        self.assertEqual(call['base']['digest'], self.request['base_digest'])
        for forbidden in ('project_root', 'project_path', 'dockerfile',
                          'command', 'argv', 'script', 'credentials'):
            self.assertNotIn(forbidden, call['request'])
        record = result['record']
        self.assertEqual(record['role'], 'extension')
        self.assertEqual(record['layers'][0]['kind'], 'base')
        self.assertEqual(record['layers'][1]['kind'], 'extension')
        self.assertEqual(record['layers'][1]['digest'],
                         'sha256:' + sha256_hex(b'approved-extension-layer-v1'))
        self.assertEqual(record['digest'], result['digest'])
        self.assertTrue(is_sha256_digest(record['record_digest']))
        # Local lookup verifies the stored record/layer and returns it.
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'AVAILABLE')
        self.assertEqual(lookup['digest'], result['digest'])
        self.assertEqual(lookup['image_key'], self.request['image_key'])
        self.assertEqual(lookup['record'], record)
        # The base record remains untouched and still verified.
        base_lookup = self.store.lookup_base(self.catalog, BASE_ID)
        self.assertEqual(base_lookup['status'], 'AVAILABLE')
        self.assertEqual(base_lookup['record']['role'], 'base')

        # A second preparation for the same image identity reuses the
        # verified cache and never invokes the builder.
        second_builder = FakeBuilder(error=AssertionError('must not rebuild'))
        reused = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=second_builder)
        self.assertEqual(reused['status'], 'REUSED')
        self.assertFalse(reused['built'])
        self.assertFalse(reused['cache_written'])
        self.assertEqual(reused['digest'], result['digest'])
        self.assertEqual(reused['image_key'], result['image_key'])
        self.assertEqual(reused['record'], record)
        self.assertEqual(second_builder.calls, [])

        # Source/profile changes share the image cache: only build/test keys
        # differ.  A fresh store with the same identity/layer builds the same
        # deterministic simulated digest.
        keys_a = im.derive_keys(
            base_digest=self.request['base_digest'],
            platform=self.request['platform'],
            toolchain=self.request['toolchain'],
            lock_digest=self.request['lock_digest'], recipe_id=RECIPE_ID,
            recipe_version=1,
            dependencies=im.resolve_recipe(
                self.catalog, recipe_id=RECIPE_ID,
                platform=PLATFORM_AMD64)['dependencies'],
            project_id=PROJECT_ID,
            source_sha256=SOURCE_SHA256, build_config={'generator': 'Ninja'},
            test_ids=['example-unit'], profiles=['standard'],
            detectors=['asan'], environment={'network': 'none'},
            collectors={'coverage': 'lcov'})
        keys_b = im.derive_keys(
            base_digest=self.request['base_digest'],
            platform=self.request['platform'],
            toolchain=self.request['toolchain'],
            lock_digest=self.request['lock_digest'], recipe_id=RECIPE_ID,
            recipe_version=1,
            dependencies=im.resolve_recipe(
                self.catalog, recipe_id=RECIPE_ID,
                platform=PLATFORM_AMD64)['dependencies'],
            project_id='b' * 64,
            source_sha256=SOURCE_SHA256_B, build_config={'generator': 'Ninja'},
            test_ids=['example-unit', 'example-integration'],
            profiles=['deep'], detectors=['asan'],
            environment={'network': 'none'}, collectors={'coverage': 'lcov'})
        self.assertEqual(keys_a.image_key, self.request['image_key'])
        self.assertEqual(keys_b.image_key, self.request['image_key'])
        self.assertNotEqual(keys_a.build_key, keys_b.build_key)
        self.assertNotEqual(keys_a.test_key, keys_b.test_key)
        fresh_store = self.make_store('fresh-store')
        self.install_base(fresh_store)
        fresh = im.prepare_image(
            self.request, catalog=self.catalog, store=fresh_store,
            builder=FakeBuilder(b'approved-extension-layer-v1'))
        self.assertEqual(fresh['status'], 'PREPARED')
        self.assertEqual(fresh['digest'], result['digest'])
        self.assertNotEqual(tree_state(self.store.root), {})
        self.assertIn('images', {part.name for part in self.store.root.iterdir()})

    def test_catalog_dependency_pin_change_builds_new_image_and_records_full_pins(self):
        self.install_base()
        old = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=FakeBuilder(b'original-pinned-layer-v1'))
        self.assertEqual(old['status'], 'PREPARED')
        original_resolved = im.resolve_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(old['record']['dependencies'],
                         original_resolved['dependencies'])
        self.assertEqual(
            {dep['id']: dep for dep in old['record']['dependencies']},
            {'cmake': {'id': 'cmake', 'version': '3.28.3',
                       'digest': 'sha256:e07b6a4a930cf64532e7ecd4021b2dcaf'
                                 '8dcc3f6a6e1b40a516ace01deffcac5'},
             'ninja': {'id': 'ninja', 'version': '1.11.1',
                       'digest': 'sha256:11eaebdf0a26efbf77d3fb355e0b8ec6'
                                 '702c6764b5df83ee9afabbfe53a0cb33'}})

        def amd64_recipe(catalog):
            return next(item for item in catalog['recipes']
                        if item['id'] == RECIPE_ID
                        and item['platform'] == PLATFORM_AMD64)

        def changed_version(c):
            amd64_recipe(c)['dependencies'][0]['version'] = '3.29.1'

        def changed_digest(c):
            amd64_recipe(c)['dependencies'][0]['digest'] = 'sha256:' + 'f' * 64

        def changed_id(c):
            amd64_recipe(c)['dependencies'][0]['id'] = 'cmake-ng'

        def added_pin(c):
            amd64_recipe(c)['dependencies'].append({
                'id': 'pkg-config', 'version': '1.8.1',
                'digest': 'sha256:' + 'e' * 64,
            })

        for mutate in (changed_version, changed_digest, changed_id, added_pin):
            with self.subTest(mutation=mutate.__name__):
                changed_catalog = copy.deepcopy(self.catalog)
                mutate(changed_catalog)
                changed_catalog = im.validate_catalog(changed_catalog)
                changed_resolved = im.resolve_recipe(
                    changed_catalog, recipe_id=RECIPE_ID,
                    platform=PLATFORM_AMD64)
                # The catalog's lock digest is unchanged; the full pin set
                # itself must still change image identity.
                self.assertEqual(changed_resolved['lock_digest'],
                                 original_resolved['lock_digest'])
                self.assertNotEqual(changed_resolved['image_key'],
                                    original_resolved['image_key'])
                self.assertNotEqual(changed_resolved['dependencies'],
                                    original_resolved['dependencies'])
                changed_request = im.build_prepare_request(
                    changed_catalog, recipe_id=RECIPE_ID,
                    platform=PLATFORM_AMD64)
                self.assertNotEqual(changed_request['image_key'],
                                    self.request['image_key'])
                # An old request or image identity is stale under new pins.
                with self.assertRaises(im.ImageError) as caught:
                    im.validate_prepare_request(
                        self.request, catalog=changed_catalog)
                self.assertEqual(caught.exception.code, 'IMAGE_REQUEST_STALE')
                builder = FakeBuilder(b'changed-pins-layer')
                result = im.prepare_image(
                    changed_request, catalog=changed_catalog, store=self.store,
                    builder=builder)
                self.assertEqual(result['status'], 'PREPARED')
                self.assertTrue(result['built'])
                self.assertTrue(result['cache_written'])
                self.assertEqual(len(builder.calls), 1)
                self.assertEqual(result['image_key'],
                                 changed_resolved['image_key'])
                self.assertNotEqual(result['digest'], old['digest'])
                self.assertEqual(result['record']['dependencies'],
                                 changed_resolved['dependencies'])
                self.assertEqual(result['record']['image_key'],
                                 changed_resolved['image_key'])
                # The pinned record passes verification only under the new
                # catalog; the old catalog still serves the old image.
                self.assertEqual(
                    self.store.lookup_recipe(
                        changed_catalog, recipe_id=RECIPE_ID,
                        platform=PLATFORM_AMD64)['digest'],
                    result['digest'])
                self.assertEqual(
                    self.store.lookup_recipe(
                        self.catalog, recipe_id=RECIPE_ID,
                        platform=PLATFORM_AMD64)['digest'],
                    old['digest'])
                # A tampered stored pin set invalidates the record even if
                # an adversary recomputes record_digest.
                record_path = (self.store.images_dir / result['digest'][7:]
                               / 'record.json')
                saved_record = record_path.read_bytes()
                try:
                    tampered = json.loads(saved_record.decode('utf-8'))
                    tampered['dependencies'][0]['version'] = '0.0.0'
                    body = dict(tampered)
                    body.pop('record_digest')
                    tampered['record_digest'] = canonical_digest(body)
                    record_path.write_text(
                        json.dumps(tampered, sort_keys=True, indent=2) + '\n',
                        encoding='utf-8')
                    self.assertEqual(
                        self.store.lookup_recipe(
                            changed_catalog, recipe_id=RECIPE_ID,
                            platform=PLATFORM_AMD64)['status'],
                        'CACHE_CORRUPT')
                finally:
                    record_path.write_bytes(saved_record)
                self.assertEqual(
                    self.store.lookup_recipe(
                        changed_catalog, recipe_id=RECIPE_ID,
                        platform=PLATFORM_AMD64)['digest'],
                    result['digest'])
        # The original image record remains intact and usable.
        lookup_old = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup_old['status'], 'AVAILABLE')
        self.assertEqual(lookup_old['digest'], old['digest'])
        self.assertEqual(lookup_old['record'], old['record'])

    def test_publish_fsync_failure_rolls_back_and_reports_failure(self):
        self.install_base()
        before = tree_state(self.store.root)
        real_fsync = im._fsync_directory
        seen = []

        def fail_filesystem_sync(directory):
            seen.append(Path(directory))
            if Path(directory) == self.store.images_dir:
                raise OSError('simulated directory fsync failure')
            return real_fsync(directory)

        with mock.patch.object(im, '_fsync_directory',
                               side_effect=fail_filesystem_sync):
            result = im.prepare_image(
                self.request, catalog=self.catalog, store=self.store,
                builder=FakeBuilder(b'never-durable-layer'))
        self.assertIn(self.store.images_dir, seen)
        self.assertEqual(result['status'], 'CACHE_WRITE_FAILED')
        self.assertIsNone(result['digest'])
        self.assertIsNone(result['record'])
        self.assertFalse(result['built'])
        self.assertFalse(result['cache_written'])
        self.assertEqual(result['reason'], 'IMAGE_STORE_WRITE_FAILED')
        # Nothing remains usable as a cache hit after the reported failure.
        self.assertEqual(tree_state(self.store.root), before)
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'UNAVAILABLE')
        self.assertIsNone(lookup['digest'])

        # Base installation also reports a stable ImageError and rolls back
        # an unfsynced publish instead of leaving a target behind.
        fresh = self.make_store('sync-failure-base-store')

        def fail_base_sync(directory):
            if Path(directory) == fresh.images_dir:
                raise OSError('simulated directory fsync failure')
            return real_fsync(directory)

        with mock.patch.object(im, '_fsync_directory',
                               side_effect=fail_base_sync):
            with self.assertRaises(im.ImageError) as caught:
                fresh.install_base(self.catalog, BASE_ID)
        self.assertEqual(caught.exception.code, 'IMAGE_STORE_WRITE_FAILED')
        self.assertEqual(list(fresh.images_dir.iterdir()), [])
        self.assertEqual(fresh.lookup_base(self.catalog, BASE_ID)['status'],
                         'UNAVAILABLE')

    def test_prepare_failures_never_overwrite_old_image_or_fake_digest(self):
        self.install_base()
        good = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=FakeBuilder(b'good-layer-v1'))
        self.assertEqual(good['status'], 'PREPARED')
        # A different image identity (arm64 variant) is prepared next.  Its
        # base is present locally, but every failure path below must leave
        # the previously prepared amd64 image and the rest of the store
        # untouched, and must never return a fabricated final digest.
        self.install_base(base_id=BASE_ID_ARM64)
        new_request = im.build_prepare_request(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_ARM64)
        self.assertNotEqual(new_request['image_key'], self.request['image_key'])
        before = tree_state(self.store.root)
        failures = [
            ('EGRESS_DENIED', im.ImageBackendError('EGRESS_DENIED', 'egress denied')),
            ('BUILD_FAILED', im.ImageBackendError('BUILD_FAILED', 'build failed')),
            ('BACKEND_UNAVAILABLE',
             im.ImageBackendError('BACKEND_UNAVAILABLE', 'backend unavailable')),
            ('BUILD_FAILED', RuntimeError('unexpected builder crash')),
        ]
        for expected, error in failures:
            with self.subTest(error=error):
                builder = FakeBuilder(b'would-replace-v2', error=error)
                result = im.prepare_image(
                    new_request, catalog=self.catalog, store=self.store,
                    builder=builder)
                self.assertEqual(result['status'], expected)
                self.assertIsNone(result['digest'])
                self.assertIsNone(result['record'])
                self.assertFalse(result['built'])
                self.assertFalse(result['cache_written'])
                self.assertTrue(result['reason'])
                self.assertEqual(len(builder.calls), 1)
                self.assertEqual(tree_state(self.store.root), before)
                lookup = self.store.lookup_recipe(
                    self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
                self.assertEqual(lookup['status'], 'AVAILABLE')
                self.assertEqual(lookup['digest'], good['digest'])
                pending = self.store.lookup_recipe(
                    self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_ARM64)
                self.assertEqual(pending['status'], 'UNAVAILABLE')
                self.assertIsNone(pending['digest'])
        # Missing builder and invalid builder output fail closed too.
        for builder, expected in (
                (None, 'BACKEND_UNAVAILABLE'),
                (FakeBuilder('not-bytes'), 'BUILD_FAILED'),
                (FakeBuilder(b''), 'BUILD_FAILED'),
                (FakeBuilder(None), 'BUILD_FAILED')):
            with self.subTest(builder=builder):
                result = im.prepare_image(
                    new_request, catalog=self.catalog, store=self.store,
                    builder=builder)
                self.assertEqual(result['status'], expected)
                self.assertIsNone(result['digest'])
                self.assertFalse(result['cache_written'])
                self.assertEqual(tree_state(self.store.root), before)
        # No base image in the trusted local store: no pull, no build, no write.
        bare_store = self.make_store('bare-store')
        bare_builder = FakeBuilder(b'never-built')
        bare = im.prepare_image(
            self.request, catalog=self.catalog, store=bare_store,
            builder=bare_builder)
        self.assertEqual(bare['status'], 'BASE_UNAVAILABLE')
        self.assertIsNone(bare['digest'])
        self.assertFalse(bare['built'])
        self.assertFalse(bare['cache_written'])
        self.assertEqual(bare_builder.calls, [])
        self.assertFalse(bare_store.root.exists())

    def test_cache_corruption_is_detected_and_fails_closed_without_overwrite(self):
        self.install_base()
        good = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=FakeBuilder(b'good-layer-v1'))
        digest = good['digest']
        image_dir = self.store.images_dir / digest[7:]
        record_path = image_dir / 'record.json'
        original_record = record_path.read_bytes()
        original_layer_files = sorted((image_dir / 'layers').glob('*.layer'))
        self.assertEqual(len(original_layer_files), 1)
        layer_path = original_layer_files[0]

        # Tamper the layer blob (valid record, wrong bytes).
        original_layer = layer_path.read_bytes()
        layer_path.write_bytes(original_layer + b'corrupted')
        corrupted_layer_state = tree_state(self.store.root)
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'CACHE_CORRUPT')
        self.assertIsNone(lookup['digest'])
        self.assertIsNone(lookup['record'])
        self.assertEqual(lookup['image_key'], self.request['image_key'])
        builder = FakeBuilder(b'new-layer-v2')
        result = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=builder)
        self.assertEqual(result['status'], 'CACHE_CORRUPT')
        self.assertIsNone(result['digest'])
        self.assertFalse(result['cache_written'])
        self.assertEqual(builder.calls, [])
        self.assertEqual(tree_state(self.store.root), corrupted_layer_state)
        self.assertEqual(layer_path.read_bytes(), original_layer + b'corrupted')
        layer_path.write_bytes(original_layer)

        # Tamper the record JSON (malformed or valid JSON with wrong digest).
        record_path.write_bytes(b'{"corrupt": true}\n')
        tampered_state = tree_state(self.store.root)
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'CACHE_CORRUPT')
        self.assertIsNone(lookup['digest'])
        builder = FakeBuilder(b'new-layer-v2')
        result = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=builder)
        self.assertEqual(result['status'], 'CACHE_CORRUPT')
        self.assertIsNone(result['digest'])
        self.assertEqual(builder.calls, [])
        self.assertEqual(tree_state(self.store.root), tampered_state)
        self.assertEqual(record_path.read_bytes(), b'{"corrupt": true}\n')
        self.assertEqual(self.store.lookup_base(self.catalog, BASE_ID)['status'],
                         'CACHE_CORRUPT')
        record_path.write_bytes(original_record)
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'AVAILABLE')
        self.assertEqual(lookup['digest'], digest)

        # Valid JSON whose digest field was changed without a valid record
        # digest is still corrupt and never returned as an image.
        parsed = json.loads(original_record.decode('utf-8'))
        parsed['digest'] = 'sha256:' + '5' * 64
        record_path.write_text(json.dumps(parsed, sort_keys=True) + '\n',
                               encoding='utf-8')
        lookup = self.store.lookup_recipe(
            self.catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
        self.assertEqual(lookup['status'], 'CACHE_CORRUPT')
        self.assertIsNone(lookup['digest'])
        record_path.write_bytes(original_record)

        # Corrupt base record also fails closed before any builder call.
        base_store = self.make_store('base-corrupt-store')
        self.install_base(base_store)
        base_record = base_store.images_dir / self.request['base_digest'][7:] / 'record.json'
        base_record.write_bytes(b'corrupted-base-record')
        builder = FakeBuilder(b'never-built')
        result = im.prepare_image(
            self.request, catalog=self.catalog, store=base_store,
            builder=builder)
        self.assertEqual(result['status'], 'CACHE_CORRUPT')
        self.assertIsNone(result['digest'])
        self.assertFalse(result['cache_written'])
        self.assertEqual(builder.calls, [])
        self.assertEqual(base_record.read_bytes(), b'corrupted-base-record')

    def test_offline_catalog_lookup_and_prepare_use_no_process_socket_or_docker(self):
        with (mock.patch.object(subprocess, 'Popen',
                                side_effect=AssertionError('no process')),
              mock.patch.object(os, 'system',
                                side_effect=AssertionError('no process')),
              mock.patch.object(socket, 'socket',
                                side_effect=AssertionError('no socket'))):
            catalog = im.load_catalog()
            store = im.LocalImageStore(self.root / 'offline-store')
            request = im.build_prepare_request(
                catalog, recipe_id=RECIPE_ID, platform=PLATFORM_AMD64)
            self.assertEqual(store.lookup_recipe(
                catalog, recipe_id=RECIPE_ID,
                platform=PLATFORM_AMD64)['status'], 'UNAVAILABLE')
            store.install_base(catalog, BASE_ID)
            built = im.prepare_image(
                request, catalog=catalog, store=store,
                builder=FakeBuilder(b'offline-layer'))
            self.assertEqual(built['status'], 'PREPARED')
            self.assertEqual(store.lookup_recipe(
                catalog, recipe_id=RECIPE_ID,
                platform=PLATFORM_AMD64)['digest'], built['digest'])
            self.assertEqual(im.catalog_digest(catalog),
                             im.catalog_digest(im.load_catalog()))

    def test_plan_catalog_keys_and_prepared_digest_integrate_with_execution_plan(self):
        project = self.root / 'plan-project'
        workspace = project / '.report-to-crash-verify'
        workspace.mkdir(parents=True)
        write_file(project / 'tests' / 'approved' / 'unit_test.cpp',
                   b'int main() { return 0; }\n')
        snapshot = ss.create_snapshot(project, workspace_root=workspace)
        self.install_base()
        built = im.prepare_image(
            self.request, catalog=self.catalog, store=self.store,
            builder=FakeBuilder(b'approved-extension-layer-v1'))
        self.assertEqual(built['status'], 'PREPARED')
        plan_catalog = {
            'schema_version': 1,
            'source_sha256': snapshot['source_sha256'],
            'image_digest': built['digest'],
            'platform': dict(PLATFORM_AMD64),
            'recipe_id': RECIPE_ID,
            'tests': [{'id': 'example-unit',
                       'path': 'tests/approved/unit_test.cpp'}],
            'profiles': {
                name: {'test_ids': ['example-unit'],
                       'limits': copy.deepcopy(ep._PROFILE_LIMITS[name])}
                for name in ep.PROFILE_NAMES
            },
        }
        plan_config = {
            'schema_version': 1,
            'policy_version': ep.POLICY_VERSION,
            'catalog': 'catalog.json',
        }
        normalized_catalog = ep.validate_catalog(
            plan_catalog, project_root=project)
        plan = ep.build_plan(
            normalized_catalog, plan_config, profile='standard',
            project_id=PROJECT_ID, run_id='20261219-121212')
        self.assertEqual(plan['source_sha256'], snapshot['source_sha256'])
        self.assertEqual(plan['image_digest'], built['digest'])
        self.assertEqual(plan['recipe_id'], RECIPE_ID)
        self.assertEqual(plan['platform'], PLATFORM_AMD64)
        # The plan's approved platform/recipe resolve in the image catalog,
        # and its source/test fields feed only build/test cache identities.
        resolved = im.resolve_recipe(
            self.catalog, recipe_id=plan['recipe_id'], platform=plan['platform'])
        self.assertEqual(resolved['image_key'], self.request['image_key'])
        keys = im.derive_keys(
            base_digest=resolved['base_digest'],
            platform=resolved['platform'], toolchain=resolved['toolchain'],
            lock_digest=resolved['lock_digest'],
            recipe_id=resolved['recipe_id'],
            recipe_version=resolved['recipe_version'],
            dependencies=resolved['dependencies'],
            project_id=plan['project_id'], source_sha256=plan['source_sha256'],
            build_config={'generator': 'Ninja', 'config': 'Release'},
            test_ids=plan['test_ids'], profiles=plan['profiles'],
            detectors=['asan'], environment={'network': 'none'},
            collectors={'coverage': 'lcov-2.0'})
        self.assertEqual(keys.image_key, resolved['image_key'])
        self.assertTrue(is_sha256_digest(keys.build_key))
        self.assertTrue(is_sha256_digest(keys.test_key))
        # An unknown source snapshot digest never produces build/test keys.
        unknown = im.derive_keys(
            base_digest=resolved['base_digest'],
            platform=resolved['platform'], toolchain=resolved['toolchain'],
            lock_digest=resolved['lock_digest'],
            recipe_id=resolved['recipe_id'],
            recipe_version=resolved['recipe_version'],
            dependencies=resolved['dependencies'],
            project_id=plan['project_id'], source_sha256=None,
            build_config={'generator': 'Ninja'}, test_ids=plan['test_ids'],
            profiles=plan['profiles'], detectors=['asan'],
            environment={'network': 'none'}, collectors={'coverage': 'lcov-2.0'})
        self.assertEqual(unknown.image_key, resolved['image_key'])
        self.assertIsNone(unknown.build_key)
        self.assertIsNone(unknown.test_key)

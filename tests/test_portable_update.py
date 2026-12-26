import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from portable_test_support import build_kwargs, make_fixture
from version_fixture import set_fixture_version
from tools.build_portable import build_portable
from tools import portable_update as update


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        fixture = make_fixture(self.root)
        skill = fixture['source_root'] / 'skills/report-to-crash-verify'
        set_fixture_version(skill, '0.5.0-rc.1')
        args = build_kwargs(fixture, self.root / 'old', keep_stage=True)
        self.live = Path(build_portable(**args)['stage'])
        set_fixture_version(skill, '0.5.0')
        args.update(version='0.5.0', out_dir=self.root / 'new', source_clean=True)
        product = build_portable(**args)
        self.archive = Path(product['archive'])
        self.sums = self.archive.parent / 'SHA256SUMS'
        self.sums.write_text(Path(product['sidecar']).read_text())
        self.kit_name = 'rtc-0.5.0-source-kit.tar.gz'
        self.kit = self.root / self.kit_name
        self.kit.write_bytes(b'fixture source kit')
        self.kit_sums = self.root / (self.kit_name + '.sha256')
        self.kit_sums.write_text(
            f'{hashlib.sha256(self.kit.read_bytes()).hexdigest()}  {self.kit_name}\n')
        self.release = dict(tag_name='v0.5.0', draft=False, prerelease=False, immutable=True,
                            assets=[dict(name=p.name, size=p.stat().st_size,
                                         digest='sha256:' + hashlib.sha256(p.read_bytes()).hexdigest())
                                    for p in (self.archive, self.sums, self.kit, self.kit_sums)])
        self.gh = self.enterContext(patch.object(update, 'gh', return_value=json.dumps(self.release)))

    def test_offline_by_default(self):
        self.assertEqual(update.inspect_update(self.live)['status'], 'offline')
        self.gh.assert_not_called()

    def test_new_checker_can_read_prior_install_but_rejects_prior_candidate(self):
        checker = update.checker
        with patch.object(checker, 'PINNED_PYTHON', '3.15.1'), \
             patch.dict(checker.PINNED_UPSTREAM, release_tag='20270101'), \
             patch.object(checker, 'PYTHON_EXECUTABLE_ARCHIVE', 'runtime/python/bin/python3.15'):
            self.assertEqual(update.inspect_update(self.live)['status'], 'offline')
            self.gh.assert_not_called()
            self.assertEqual(update.inspect_update(self.live, check=True)['status'], 'available')
            self.assertFalse(checker.check_archive(self.archive)['success'])
            (self.live / 'bin/rtc').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'changed installation'):
                update.inspect_update(self.live, check=True)
            self.assertEqual(self.gh.call_count, 1)

    def test_unknown_runtime_cannot_be_preflighted(self):
        marker = self.live / 'portable.json'
        marker.write_text(marker.read_text().replace('+20261215-', '+20261101-'))
        with self.assertRaises(update.checker.ArchiveError):
            update.inspect_update(self.live, check=True)
        self.gh.assert_not_called()

    def test_rc_to_stable_is_explicit_and_read_only(self):
        self.assertEqual(update.inspect_update(self.live, check=True)['status'], 'available')
        self.assertEqual(self.gh.call_count, 1)
        self.assertIn('/releases/latest', self.gh.call_args.args[-1])
        self.assertTrue((self.live / 'VERSION').read_text().startswith('0.5.0-rc.1'))

    def test_skip_draft_prerelease_and_old(self):
        for change in (dict(draft=True), dict(prerelease=True), dict(tag_name='v0.4.0'),
                       dict(tag_name='v0.6.0-rc.2')):
            self.gh.return_value = json.dumps(self.release | change)
            self.assertEqual(update.inspect_update(self.live, check=True)['status'], 'no_update')
        self.assertGreater(update.version('0.10.0'), update.version('0.9.9'))

    def test_unknown_files_legacy_conflict_and_escape_stop_before_network(self):
        for name in ('user-data', 'install.json', 'untracked-dir', 'outside-link'):
            p = self.live / name
            if name == 'outside-link':
                p.symlink_to(self.root)
            elif name == 'untracked-dir':
                p.mkdir()
            else:
                p.write_text('keep')
            with self.assertRaises(ValueError):
                update.inspect_update(self.live, check=True)
            if name == 'untracked-dir':
                p.rmdir()
            else:
                p.unlink()
        (self.live / 'SKILL.md').write_text('changed')
        with self.assertRaises(ValueError):
            update.inspect_update(self.live, check=True)
        self.gh.assert_not_called()

    def test_missing_target_or_bad_release_metadata(self):
        for change in (dict(name='other'), dict(size=-1), dict(digest='bad')):
            assets = self.release['assets']
            self.gh.return_value = json.dumps(self.release | dict(assets=[assets[0] | change, assets[1]]))
            with self.assertRaises(ValueError):
                update.inspect_update(self.live, check=True)

    def test_explicit_legacy_owner_blocks_query(self):
        manifest = self.root / 'install.json'
        manifest.write_text(json.dumps({'skill_path': str(self.live)}))
        with self.assertRaisesRegex(ValueError, 'legacy'):
            update.inspect_update(self.live, check=True, legacy_manifest=manifest)
        self.gh.assert_not_called()

    def verify(self):
        return update.inspect_update(self.live, check=True, archive=self.archive, commit='a' * 40)

    def test_verifies_both_assets_and_binds_commit(self):
        self.assertEqual(self.verify()['status'], 'verified')
        commands = [c.args for c in self.gh.call_args_list]
        self.assertEqual(sum(c[:2] == ('release', 'verify-asset') for c in commands), 2)
        attest = [c for c in commands if c[:2] == ('attestation', 'verify')]
        self.assertEqual(len(attest), 2)
        for c in attest:
            self.assertIn('--deny-self-hosted-runners', c)
            self.assertIn('a' * 40, c)

    def test_verification_fails_closed(self):
        with self.assertRaises(ValueError):
            update.inspect_update(self.live, check=True, archive=self.archive, commit='b' * 40)
        self.gh.return_value = json.dumps(self.release | dict(immutable=False))
        with self.assertRaises(ValueError):
            self.verify()
        self.gh.side_effect = [json.dumps(self.release), ValueError('verification failed')]
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            self.verify()

    def test_changed_archive_or_checksum_rejected(self):
        for p in (self.archive, self.sums):
            data = p.read_bytes()
            p.write_bytes(b'x' + data[1:])
            with self.assertRaises(ValueError):
                self.verify()
            p.write_bytes(data)

    def test_verification_requires_source_backup_assets_and_sidecar_shape(self):
        complete = json.loads(json.dumps(self.release))
        for asset in (self.kit, self.kit_sums):
            missing = [item for item in complete['assets'] if item['name'] != asset.name]
            self.gh.return_value = json.dumps(complete | dict(assets=missing))
            with self.assertRaisesRegex(ValueError, 'source-kit'):
                self.verify()
        wrong_size = json.loads(json.dumps(complete))
        sidecar = next(item for item in wrong_size['assets'] if item['name'] == self.kit_sums.name)
        sidecar['size'] += 1
        self.gh.return_value = json.dumps(wrong_size)
        with self.assertRaisesRegex(ValueError, 'source-kit sidecar'):
            self.verify()

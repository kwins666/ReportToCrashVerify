"""Tests for the explicit host-side fuzz-driver runner contract."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import run_fuzz_driver as runner


class FuzzDriverRunnerTests(unittest.TestCase):
    def test_docker_command_is_fixed_and_isolated(self):
        command = runner.build_docker_command(
            image='rtc-fuzz-toolchain:bookworm',
            driver='/tmp/driver',
            work_dir='/tmp/work',
            fuzzer_args=['/tmp/corpus', '-max_total_time=10'],
            cpus=1, memory_mb=1024, pids_limit=128,
            container_name='rtc-fuzz-test')
        joined = ' '.join(command)
        for token in (
                '--network none', '--read-only', '--cap-drop=ALL',
                '--security-opt=no-new-privileges', '--user=65534:65534',
                '--cpus 1', '--memory 1024m', '--pids-limit 128',
                '/binaries/fuzz-target:ro', '/work'):
            self.assertIn(token, joined)
        self.assertEqual(command[-2:], ['/tmp/corpus', '-max_total_time=10'])

    def test_fuzzer_args_are_data_only_and_support_runs(self):
        args = runner._fuzzer_args(
            max_total_time=30, max_len=512, timeout=10, rss_limit_mb=2048,
            runs=7, extra_args=['-dict=/tmp/tokens.dict'])
        self.assertEqual(args[0], '/tmp/corpus')
        self.assertIn('-runs=7', args)
        self.assertIn('-dict=/tmp/tokens.dict', args)
        self.assertIn('-artifact_prefix=/work/artifacts/', args)

    def test_parse_log_extracts_observations_without_claiming_verdict(self):
        text = (
            '#2\tINITED cov: 455 ft: 456 corp: 1/48b exec/s: 0\n'
            '==8==ERROR: AddressSanitizer: memcpy-param-overlap: ranges\n'
            'SUMMARY: AddressSanitizer: memcpy-param-overlap\n'
            'stat::number_of_executed_units: 2\n'
            'stat::new_units_added: 0\n')
        parsed = runner.parse_fuzz_log(text)
        self.assertEqual(parsed['asan_error_type'], 'memcpy-param-overlap')
        self.assertEqual(parsed['coverage'], {'cov': 455, 'ft': 456,
                                              'corp': '1/48b'})
        self.assertEqual(parsed['executed_units'], 2)
        self.assertEqual(parsed['new_units_added'], 0)
        self.assertEqual(parsed['ubsan_errors'], 0)

    def test_parse_log_counts_ubsan_and_handles_no_coverage(self):
        parsed = runner.parse_fuzz_log('runtime error: applying zero offset\n')
        self.assertEqual(parsed['ubsan_errors'], 1)
        self.assertIsNone(parsed['coverage'])
        self.assertIsNone(parsed['asan_error_type'])

    def test_requires_explicit_host_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                code = runner.main([
                    '--driver', '/tmp/driver', '--output', tmp + '/run'])
            self.assertEqual(code, 2)
            reply = json.loads(out.getvalue())
            self.assertFalse(reply['success'])
            self.assertEqual(reply['errors'][0]['code'], 'NEED_AUTHORIZATION')

    def test_output_must_be_new_and_corpus_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / 'existing'
            existing.mkdir()
            with self.assertRaises(ValueError):
                runner._prepare_output(existing, None)
            corpus = Path(tmp) / 'corpus'
            corpus.mkdir()
            (corpus / 'sub').mkdir()
            with self.assertRaises(ValueError):
                runner._prepare_output(Path(tmp) / 'new', corpus)

    def test_prepare_output_copies_regular_seeds_and_sets_writable_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / 'corpus'
            corpus.mkdir()
            (corpus / 'seed').write_bytes(b'hello')
            out = runner._prepare_output(Path(tmp) / 'out', corpus)
            self.assertEqual((out / 'input-corpus' / 'seed').read_bytes(),
                             b'hello')
            self.assertTrue((out / 'artifacts').is_dir())
            self.assertTrue((out / 'expanded-corpus').is_dir())

    def test_local_backend_runs_without_docker_and_records_unverified_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / 'fake-driver.py'
            driver.write_text(
                '#!' + sys.executable + '\n'
                'import os, pathlib, resource, sys\n'
                'args = sys.argv[1:]\n'
                'corpus = pathlib.Path(args[0])\n'
                'prefix = None\n'
                'for arg in args:\n'
                '    if arg.startswith("-artifact_prefix="):\n'
                '        prefix = pathlib.Path(arg.split("=", 1)[1])\n'
                'print("ARGS=" + repr(args))\n'
                'print("ENV_HOME=" + os.environ.get("HOME", ""))\n'
                'print("ENV_ASAN=" + os.environ.get("ASAN_OPTIONS", ""))\n'
                'print("RLIMIT_CPU=" + repr(resource.getrlimit(resource.RLIMIT_CPU)))\n'
                'print("RLIMIT_CORE=" + repr(resource.getrlimit(resource.RLIMIT_CORE)))\n'
                'if prefix is not None:\n'
                '    prefix.mkdir(parents=True, exist_ok=True)\n'
                '    (prefix / "crash-fake").write_bytes(b"fake-crash")\n'
                '(corpus / "generated-seed").write_bytes(b"new")\n'
                'print("#1 INITED cov: 12 ft: 4 corp: 1/5b")\n'
                'print("ERROR: AddressSanitizer: heap-buffer-overflow")\n'
                'print("SUMMARY: AddressSanitizer: heap-buffer-overflow")\n'
                'print("stat::number_of_executed_units: 1")\n'
                'print("stat::new_units_added: 0")\n'
                'sys.exit(1)\n', encoding='utf-8')
            driver.chmod(0o755)
            corpus = root / 'corpus'
            corpus.mkdir()
            (corpus / 'seed').write_bytes(b'seed')
            out = root / 'out'
            captured = {}
            real_gate = runner.policy.execution_gate

            def wrapped_gate(request):
                captured['request'] = dict(request)
                return real_gate(request)

            def docker_must_not_run(*args, **kwargs):
                raise AssertionError('local backend must not invoke Docker')

            with mock.patch.object(
                    runner.policy, 'execution_gate', side_effect=wrapped_gate), \
                    mock.patch.object(
                        runner.subprocess, 'run', side_effect=docker_must_not_run):
                with redirect_stdout(io.StringIO()):
                    code = runner.main([
                        '--authorized', '--backend', 'local',
                        '--driver', str(driver), '--corpus', str(corpus),
                        '--output', str(out), '--max-total-time', '5',
                        '--max-len', '64', '--rss-limit-mb', '128',
                        '--runs', '1', '--extra-arg=-verbosity=0'])
            self.assertEqual(code, 0)
            run = json.loads((out / 'run.json').read_text())
            self.assertEqual(run['backend'], 'local')
            self.assertIsNone(run['image'])
            self.assertIsNone(run['container_options'])
            self.assertEqual(run['gate'], {'decision': 'ALLOW',
                                           'reason': 'HOST_AUTHORIZED'})
            self.assertEqual(captured['request']['environment'], 'host')
            self.assertTrue(captured['request']['authorized'])
            self.assertIs(captured['request']['isolation_verified'], False)
            self.assertEqual(run['isolation']['kind'], 'host_local')
            self.assertIs(run['isolation']['verified'], False)
            self.assertIs(run['isolation']['container_isolated'], False)
            self.assertEqual(run['local_options']['rss_limit_mb'], 128)
            self.assertIs(run['local_options']['cpus_enforced'], False)
            self.assertIs(run['local_options']['memory_mb_enforced'], False)
            self.assertIs(run['local_options']['pids_limit_enforced'], False)
            self.assertGreaterEqual(len(run['limitations']), 3)
            self.assertIn('no container', ' '.join(run['limitations']))
            self.assertEqual(run['exit_code'], 1)
            self.assertEqual(run['observations']['asan_error_type'],
                             'heap-buffer-overflow')
            self.assertEqual(run['observations']['coverage'],
                             {'cov': 12, 'ft': 4, 'corp': '1/5b'})
            self.assertEqual(run['crash_artifacts'], ['crash-fake'])
            self.assertEqual((out / 'input-corpus' / 'seed').read_bytes(),
                             b'seed')
            self.assertFalse((out / 'input-corpus' / 'generated-seed').exists())
            self.assertEqual(
                (out / 'expanded-corpus' / 'generated-seed').read_bytes(),
                b'new')
            self.assertEqual((out / 'artifacts' / 'crash-fake').read_bytes(),
                             b'fake-crash')
            log = (out / 'log.txt').read_text()
            self.assertIn('-max_len=64', log)
            self.assertIn('-rss_limit_mb=128', log)
            self.assertIn('-runs=1', log)
            self.assertIn('-verbosity=0', log)
            self.assertIn('ENV_ASAN=' + runner.DEFAULT_ASAN_OPTIONS, log)
            self.assertIn('RLIMIT_CORE=(0, 0)', log)
            home_line = next(line for line in log.splitlines()
                             if line.startswith('ENV_HOME='))
            self.assertNotEqual(home_line, 'ENV_HOME=' + str(Path.home()))
            self.assertNotIn(str(corpus), log)

    def test_local_backend_rejects_image_and_non_executable_driver(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / 'driver'
            driver.write_text('#!/bin/sh\nexit 0\n')
            driver.chmod(0o644)
            out = root / 'out'
            with redirect_stdout(io.StringIO()):
                code = runner.main([
                    '--authorized', '--backend', 'local',
                    '--driver', str(driver), '--output', str(out)])
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

            driver.chmod(0o755)
            out2 = root / 'out2'
            with redirect_stdout(io.StringIO()) as stream:
                code = runner.main([
                    '--authorized', '--backend', 'local',
                    '--image', 'rtc-fuzz-toolchain:bookworm',
                    '--driver', str(driver), '--output', str(out2)])
            self.assertEqual(code, 2)
            reply = json.loads(stream.getvalue())
            self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
            self.assertFalse(out2.exists())

    def test_default_docker_backend_does_not_fall_back_when_docker_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / 'driver-ran'
            driver = root / 'driver'
            driver.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\n')
            driver.chmod(0o755)
            out = root / 'out'
            with mock.patch.object(
                    runner.subprocess, 'run',
                    side_effect=FileNotFoundError('docker missing')):
                with redirect_stdout(io.StringIO()) as stream:
                    code = runner.main([
                        '--authorized', '--driver', str(driver),
                        '--output', str(out)])
            self.assertEqual(code, 2)
            reply = json.loads(stream.getvalue())
            self.assertEqual(reply['errors'][0]['code'], 'EXECUTION_FAILED')
            run = json.loads((out / 'run.json').read_text())
            self.assertEqual(run['backend'], 'docker')
            self.assertEqual(run['image'], runner.DEFAULT_IMAGE)
            self.assertFalse(marker.exists())

    def test_local_backend_timeout_kills_process_group_and_records_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / 'sleep-driver'
            driver.write_text('#!/bin/sh\nsleep 30\n')
            driver.chmod(0o755)
            out = root / 'out'
            with mock.patch.object(runner, 'EXECUTION_TIMEOUT_GRACE', 0):
                started = time.monotonic()
                with redirect_stdout(io.StringIO()):
                    code = runner.main([
                        '--authorized', '--backend', 'local',
                        '--driver', str(driver), '--output', str(out),
                        '--max-total-time', '1', '--rss-limit-mb', '128'])
                elapsed = time.monotonic() - started
            self.assertEqual(code, 0)
            self.assertLess(elapsed, 8.0)
            run = json.loads((out / 'run.json').read_text())
            self.assertIs(run['timed_out'], True)
            self.assertIsNone(run['exit_code'])
            self.assertEqual(run['backend'], 'local')

    def test_script_bootstraps_its_import_path_under_isolated_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            script = Path(runner.__file__).resolve()
            true_driver = shutil.which('true')
            self.assertIsNotNone(true_driver)
            completed = subprocess.run(
                [sys.executable, '-I', '-B', str(script),
                 '--authorized', '--backend', 'local',
                 '--driver', true_driver, '--output', str(out),
                 '--max-total-time', '1'],
                capture_output=True, text=True, timeout=30,
                cwd=tmp, env={'PATH': os.environ.get('PATH', '')})
            self.assertEqual(completed.returncode, 0, completed.stderr)
            run = json.loads((out / 'run.json').read_text())
            self.assertEqual(run['backend'], 'local')
            self.assertEqual(run['exit_code'], 0)


if __name__ == '__main__':
    unittest.main()

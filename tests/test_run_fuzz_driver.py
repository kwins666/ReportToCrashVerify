"""Tests for the explicit host-side fuzz-driver runner contract."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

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


if __name__ == '__main__':
    unittest.main()

"""Contract tests for the isolated portable-runtime invocation probe."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from tools.probe_portable import invoke


ROOT = Path(__file__).resolve().parents[1]
ENTRY = (ROOT / 'skills/report-to-crash-verify/scripts/rtc.py').resolve()
PYTHON = Path(sys.executable).absolute()


class ProbeTests(unittest.TestCase):
    def test_script_directory_import_and_main_alias_survive_foreign_cwd(self):
        source = '''\
import json
import os
import sys
sys.modules.setdefault('rtc', sys.modules[__name__])
from helper import MARKER
print(json.dumps({
    'argv': sys.argv[1:],
    'main': __name__,
    'alias': sys.modules['rtc'] is sys.modules['__main__'],
    'marker': MARKER,
    'script_dir_first': sys.path[0] == os.path.dirname(__file__),
    'isolated': sys.flags.isolated,
    'no_bytecode': sys.flags.dont_write_bytecode,
    'cwd': os.getcwd(),
    'env': {key: os.environ.get(key) for key in
            ('HOME', 'PATH', 'PYTHONHOME', 'PYTHONPATH', 'LC_ALL')},
    'python': sys.executable,
}, ensure_ascii=False))
'''
        with TemporaryDirectory(prefix='rtc 空格 中文 ') as tmp:
            root = Path(tmp).resolve()
            script_dir = root / '脚本 目录'
            cwd = root / '外部 工作 目录'
            script_dir.mkdir()
            cwd.mkdir()
            (script_dir / 'helper.py').write_text(
                "MARKER = 'from-script-directory'\n", encoding='utf-8')
            (cwd / 'helper.py').write_text(
                "raise RuntimeError('cwd module was imported')\n", encoding='utf-8')
            entry = script_dir / 'probe entry.py'
            entry.write_text(source, encoding='utf-8')

            p = invoke(PYTHON, entry, cwd, ['--flag', '中文 参数', '--', ''])

            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stderr, '')
            data = json.loads(p.stdout)
            self.assertEqual(data['argv'],
                             ['--flag', '中文 参数', '--', ''])
            self.assertEqual(data['main'], '__main__')
            self.assertTrue(data['alias'])
            self.assertEqual(data['marker'], 'from-script-directory')
            self.assertTrue(data['script_dir_first'], data)
            self.assertTrue(data['isolated'])
            self.assertTrue(data['no_bytecode'])
            self.assertEqual(data['cwd'], str(cwd))
            self.assertEqual(data['python'], str(PYTHON))
            self.assertEqual(data['env'], {
                'HOME': str(cwd),
                'PATH': '/nonexistent',
                'PYTHONHOME': '/invalid',
                'PYTHONPATH': '/invalid',
                'LC_ALL': 'C',
            })
            self.assertFalse((script_dir / '__pycache__').exists())
            self.assertFalse((cwd / '__pycache__').exists())

    def test_foreign_cwd_and_poisoned_environment(self):
        with TemporaryDirectory(prefix='rtc 空格 ') as tmp:
            cwd = Path(tmp).resolve()
            p = invoke(PYTHON, ENTRY, cwd, ['--invalid-portable-probe'])
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertEqual(p.stderr, '')
            reply = json.loads(p.stdout)
            self.assertEqual(set(reply),
                             {'success', 'run_id', 'data', 'warnings', 'errors'})
            self.assertFalse(reply['success'])
            self.assertEqual(reply['errors'], [{
                'code': 'BAD_ARGUMENTS',
                'message': 'invalid command line arguments',
            }])
            self.assertEqual(list(cwd.iterdir()), [])

    def test_actual_cli_core_flow_from_foreign_cwd(self):
        with TemporaryDirectory(prefix='rtc 外部 cwd ') as tmp:
            root = Path(tmp).resolve()
            cwd = root / '外部 工作 目录'
            project = root / '项目 空格 '
            output = root / '输出 空格 '
            for directory in (cwd, project, output):
                directory.mkdir()
            base = ['--project', str(project), '--output', str(output)]

            init = invoke(PYTHON, ENTRY, cwd, ['init', *base])
            self.assertEqual(init.returncode, 0, init.stderr)
            self.assertEqual(init.stderr, '')
            init_reply = json.loads(init.stdout)
            self.assertTrue(init_reply['success'])
            run_id = init_reply['run_id']
            self.assertRegex(run_id, r'^\d{8}-\d{6}$')
            self.assertEqual(init_reply['data']['run_id'], run_id)
            self.assertEqual(init_reply['data']['versions']['rtc'], '0.5.0-rc.1')
            self.assertEqual(init_reply['data']['versions']['skill'], '0.5.0-rc.1')

            status = invoke(PYTHON, ENTRY, cwd, ['status', *base])
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertEqual(status.stderr, '')
            status_reply = json.loads(status.stdout)
            self.assertTrue(status_reply['success'])
            self.assertEqual(status_reply['run_id'], run_id)
            self.assertEqual(status_reply['data']['run_id'], run_id)

            report = invoke(PYTHON, ENTRY, cwd,
                            ['report', *base, '--run', run_id,
                             '--locale', 'zh-CN'])
            self.assertEqual(report.returncode, 0, report.stderr)
            self.assertEqual(report.stderr, '')
            report_reply = json.loads(report.stdout)
            self.assertTrue(report_reply['success'])
            self.assertEqual(report_reply['run_id'], run_id)
            self.assertEqual(report_reply['data']['locale'], 'zh-CN')
            localized_ref = report_reply['data']['localized_artifacts'][0]
            self.assertEqual(localized_ref, 'reports/summary.zh-CN.html')
            localized = output / 'runs' / run_id / localized_ref
            self.assertTrue(localized.is_file(), localized)
            self.assertEqual(localized.name, 'summary.zh-CN.html')
            self.assertIn('证据裁决库 v0.5.0-rc.1',
                          localized.read_text(encoding='utf-8'))

            validate = invoke(PYTHON, ENTRY, cwd,
                              ['validate', *base, '--run', run_id])
            self.assertEqual(validate.returncode, 0, validate.stderr)
            self.assertEqual(validate.stderr, '')
            validate_reply = json.loads(validate.stdout)
            self.assertTrue(validate_reply['success'])
            self.assertEqual(validate_reply['run_id'], run_id)
            self.assertTrue(validate_reply['data']['valid'])
            self.assertEqual(validate_reply['data']['errors'], [])
            self.assertEqual(list(cwd.iterdir()), [])

    def test_missing_entry_fails_without_writing_cwd(self):
        with TemporaryDirectory(prefix='rtc 缺入口 ') as tmp:
            cwd = Path(tmp).resolve()
            missing = cwd / 'missing entry.py'
            p = invoke(PYTHON, missing, cwd, [])
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(p.stdout, '')
            self.assertTrue(p.stderr)
            self.assertEqual(list(cwd.iterdir()), [])

    def test_read_only_directories_allow_launch_without_writes(self):
        with TemporaryDirectory(prefix='rtc 只读 ') as tmp:
            root = Path(tmp).resolve()
            script_dir = root / '只读 脚本'
            cwd = root / '只读 cwd'
            script_dir.mkdir()
            cwd.mkdir()
            entry = script_dir / 'entry.py'
            entry.write_text(
                'import json, sys; print(json.dumps(sys.argv[1:], ensure_ascii=False))\n',
                encoding='utf-8')
            script_dir.chmod(0o555)
            cwd.chmod(0o555)
            try:
                p = invoke(PYTHON, entry, cwd, ['只读', '--flag'])
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(p.stderr, '')
                self.assertEqual(json.loads(p.stdout), ['只读', '--flag'])
                self.assertEqual(list(cwd.iterdir()), [])
                self.assertEqual(list(script_dir.iterdir()), [entry])
            finally:
                script_dir.chmod(0o755)
                cwd.chmod(0o755)

    def test_read_only_output_fails_as_io_error(self):
        with TemporaryDirectory(prefix='rtc 只读输出 ') as tmp:
            root = Path(tmp).resolve()
            cwd = root / 'cwd'
            project = root / 'project'
            output = root / '输出 只读'
            for directory in (cwd, project, output):
                directory.mkdir()
            output.chmod(0o555)
            try:
                p = invoke(PYTHON, ENTRY, cwd, [
                    'init', '--project', str(project),
                    '--output', str(output)])
                self.assertEqual(p.returncode, 4, p.stderr)
                self.assertEqual(p.stderr, '')
                reply = json.loads(p.stdout)
                self.assertFalse(reply['success'])
                self.assertEqual(reply['errors'][0]['code'], 'IO_ERROR')
                self.assertEqual(list(output.iterdir()), [])
                self.assertEqual(list(cwd.iterdir()), [])
            finally:
                output.chmod(0o755)

    def test_missing_launcher_raises_instead_of_falling_back(self):
        with TemporaryDirectory(prefix='rtc 缺启动器 ') as tmp:
            cwd = Path(tmp).resolve()
            with self.assertRaises(FileNotFoundError):
                invoke(cwd / 'missing-python', ENTRY, cwd,
                       ['--invalid-portable-probe'])
            self.assertEqual(list(cwd.iterdir()), [])

    def test_relative_paths_are_rejected_before_launch(self):
        with TemporaryDirectory(prefix='rtc 相对路径 ') as tmp:
            cwd = Path(tmp).resolve()
            for python, entry, working in (
                    (Path('python3'), ENTRY, cwd),
                    (PYTHON, Path('entry.py'), cwd),
                    (PYTHON, ENTRY, Path('.'))):
                with self.subTest(python=python, entry=entry, cwd=working):
                    with self.assertRaises(ValueError):
                        invoke(python, entry, working, [])
            self.assertEqual(list(cwd.iterdir()), [])


if __name__ == '__main__':
    unittest.main()

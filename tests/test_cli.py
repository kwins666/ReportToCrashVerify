"""Process-level contract tests for the rtc.py command boundary."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from cli_support import (
    ENTRY,
    SCRIPTS,
    call,
    call_script,
    decoded_json_documents,
    invoke,
    reply_from,
)


# A test-only command table proves that the shared rtc.main/parser/exit-code
# machinery works for successful and failing handlers. Production commands are
# added by later tasks; rtc.py itself registers none in Task 1.
HARNESS = r'''\
import sys

sys.path.insert(0, __SCRIPTS__)
from rtc import CommandError, RtcArgumentParser, main, response


def echo(args):
    return response(
        {'text': args.text, 'count': args.count},
        run_id='RUN-1',
        warnings=['sample warning'],
    )


def fail(args):
    if args.kind == 'state':
        raise CommandError('STATE_CONFLICT', 'the requested run is unavailable')
    if args.kind == 'io':
        raise CommandError('IO_ERROR', 'workspace could not be written')
    if args.kind == 'os':
        raise OSError('SECRET-OS-DETAIL')
    if args.kind == 'crash':
        raise RuntimeError('SECRET-CRASH-DETAIL')
    if args.kind == 'shape':
        return {'not': 'an envelope'}
    if args.kind == 'data':
        return response({'ratio': float('nan')})
    if args.kind == 'returned-state':
        return response({}, errors=[{
            'code': 'STATE_CONFLICT',
            'message': 'the requested run is unavailable',
        }])
    return response({}, errors=[{
        'code': 'BAD_ARGUMENTS',
        'message': 'the requested value is not allowed',
    }])


parser = RtcArgumentParser(prog='rtc-test-harness')
commands = parser.add_subparsers(dest='command', metavar='COMMAND')
commands.required = True

echo_parser = commands.add_parser('echo')
echo_parser.add_argument('--text', required=True)
echo_parser.add_argument('--count', type=int, choices=(1, 2))
echo_parser.set_defaults(handler=echo)

fail_parser = commands.add_parser('fail')
fail_parser.add_argument(
    '--kind',
    required=True,
    choices=('state', 'io', 'os', 'crash', 'shape', 'data',
             'returned-state', 'returned-input'),
)
fail_parser.set_defaults(handler=fail)

raise SystemExit(main(parser=parser))
'''


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def harness(self):
        script = self.root / 'rtc_test_harness.py'
        script.write_text(
            HARNESS.replace('__SCRIPTS__', repr(str(SCRIPTS))), encoding='utf-8')
        return script


class ArgumentContractTests(CliTestCase):
    def test_unknown_command_is_bad_arguments(self):
        reply = call(self.root, 'unknown', code=2)
        self.assertEqual(
            [item['code'] for item in reply['errors']], ['BAD_ARGUMENTS'])
        self.assertEqual(set(reply['errors'][0]), {'code', 'message'})
        self.assertIsNone(reply['run_id'])
        self.assertEqual(reply['data'], {})
        self.assertEqual(reply['warnings'], [])

    def test_empty_command_line_is_bad_arguments(self):
        reply = call(self.root, code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_unrecognized_and_missing_option_values_are_bad_arguments(self):
        for argv in (('--not-an-option',), ('--run',), ('--project',)):
            with self.subTest(argv=argv):
                reply = call(self.root, *argv, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_duplicate_public_options_are_bad_arguments(self):
        for argv in (
            ('--run', 'one', '--run', 'two'),
            ('--run=one', '--run=two'),
            ('--project', 'a', '--project', 'b'),
            ('--output', 'a', '--output', 'b'),
        ):
            with self.subTest(argv=argv):
                reply = call(self.root, *argv, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertIn('duplicate', reply['errors'][0]['message'])

    def test_duplicate_command_options_are_bad_arguments(self):
        harness = self.harness()
        reply = call_script(
            self.root, harness, 'echo', '--text', 'ok',
            '--text', 'SECRET-VALUE', code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertIn('duplicate', reply['errors'][0]['message'])

        reply = call_script(
            self.root, harness, 'echo', '--text=one', '--text=two', code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_missing_required_argument_and_invalid_choice_are_bad_arguments(self):
        harness = self.harness()
        reply = call_script(self.root, harness, 'echo', code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')

        proc = invoke(
            self.root, 'echo', '--text', 'visible', '--count', 'SECRET-COUNT',
            script=harness)
        reply = reply_from(proc, code=2)
        self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(proc.stderr, '')
        self.assertNotIn('SECRET-COUNT', proc.stdout + proc.stderr)
        self.assertNotIn('visible', proc.stdout + proc.stderr)

    def test_argument_errors_do_not_echo_unicode_or_sensitive_values(self):
        secret = 'sk-live-\u79d8\u5bc6-TOKEN-42'
        proc = invoke(self.root, '未知命令', '--token', secret)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stderr, '')
        self.assertNotIn(secret, proc.stdout)
        self.assertNotIn('未知命令', proc.stdout)
        self.assertNotIn('--token', proc.stdout)
        self.assertNotIn('Traceback', proc.stdout + proc.stderr)
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
        reply = reply_from(proc, code=2)
        message = reply['errors'][0]['message']
        self.assertTrue(message)
        self.assertLessEqual(len(message), 120)
        self.assertNotIn('\n', message)

    def test_stdout_is_exactly_one_json_object_without_usage_text(self):
        for argv in (
            (),
            ('unknown',),
            ('--run',),
            ('--project', 'x', '--project', 'y'),
        ):
            with self.subTest(argv=argv):
                proc = invoke(self.root, *argv)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stderr, '')
                documents = decoded_json_documents(proc.stdout)
                self.assertEqual(len(documents), 1)
                self.assertIsInstance(documents[0], dict)
                self.assertTrue(proc.stdout.endswith('\n'))
                self.assertEqual(proc.stdout.count('\n'), 1)
                self.assertNotIn('usage:', proc.stdout.lower())

    def test_error_items_are_short_machine_readable_and_stable(self):
        for argv in (
            (),
            ('unknown',),
            ('--run',),
            ('--run', 'a', '--run', 'b'),
        ):
            with self.subTest(argv=argv):
                reply = call(self.root, *argv, code=2)
                self.assertIs(reply['success'], False)
                self.assertIs(reply['success'], not reply['errors'])
                self.assertIsInstance(reply['warnings'], list)
                for item in reply['errors']:
                    self.assertEqual(set(item), {'code', 'message'})
                    self.assertRegex(item['code'], r'^[A-Z][A-Z0-9_]+$')
                    self.assertIsInstance(item['message'], str)
                    self.assertTrue(0 < len(item['message']) <= 120)
                    self.assertNotIn('\n', item['message'])
                    self.assertNotIn('\r', item['message'])


class SuccessAndExitCodeTests(CliTestCase):
    def test_success_is_one_unicode_json_object_and_exits_zero(self):
        harness = self.harness()
        text = '失败与复核 — café — 😀\nline two'
        proc = invoke(
            self.root, 'echo', '--text', text, '--count', '2', script=harness)
        reply = reply_from(proc, code=0)
        self.assertEqual(proc.stderr, '')
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
        self.assertEqual(proc.stdout.count('\n'), 1)
        self.assertIn('失败与复核', proc.stdout)
        self.assertIs(reply['success'], True)
        self.assertEqual(reply['run_id'], 'RUN-1')
        self.assertEqual(reply['data'], {'text': text, 'count': 2})
        self.assertEqual(reply['warnings'], ['sample warning'])
        self.assertEqual(reply['errors'], [])

    def test_documented_failure_codes_map_to_exit_codes_three_and_four(self):
        harness = self.harness()
        for kind, code, error_code in (
            ('state', 3, 'STATE_CONFLICT'),
            ('returned-state', 3, 'STATE_CONFLICT'),
            ('io', 4, 'IO_ERROR'),
            ('os', 4, 'IO_ERROR'),
        ):
            with self.subTest(kind=kind):
                proc = invoke(
                    self.root, 'fail', '--kind', kind, script=harness)
                self.assertEqual(proc.stderr, '')
                reply = reply_from(proc, code=code)
                self.assertEqual(
                    [item['code'] for item in reply['errors']], [error_code])
                self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
                self.assertNotIn('SECRET-OS-DETAIL', proc.stdout)

    def test_handler_returned_input_error_envelope_exits_two(self):
        harness = self.harness()
        reply = call_script(
            self.root, harness, 'fail', '--kind', 'returned-input', code=2)
        self.assertEqual(reply['errors'], [{
            'code': 'BAD_ARGUMENTS',
            'message': 'the requested value is not allowed',
        }])

    def test_internal_failures_are_safe_single_json_and_do_not_echo_details(self):
        harness = self.harness()
        for kind in ('crash', 'data', 'shape'):
            with self.subTest(kind=kind):
                proc = invoke(
                    self.root, 'fail', '--kind', kind, script=harness)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stderr, '')
                self.assertNotIn(
                    'SECRET-CRASH-DETAIL', proc.stdout + proc.stderr)
                self.assertNotIn('Traceback', proc.stdout + proc.stderr)
                self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
                reply = reply_from(proc, code=1)
                self.assertEqual(reply['errors'], [{
                    'code': 'INTERNAL_ERROR',
                    'message': 'internal error',
                }])
                self.assertIs(reply['success'], False)
                self.assertIsNone(reply['run_id'])
                self.assertEqual(reply['data'], {})
                self.assertEqual(reply['warnings'], [])


class ResponseHelperTests(unittest.TestCase):
    def test_response_shape_uses_errors_for_success_and_copies_lists(self):
        import rtc

        data = {'items': [1, 2]}
        warnings = ['w']
        errors = []
        reply = rtc.response(
            data, run_id='RUN-7', warnings=warnings, errors=errors)
        self.assertEqual(reply, {
            'success': True,
            'run_id': 'RUN-7',
            'data': data,
            'warnings': ['w'],
            'errors': [],
        })
        warnings.append('later')
        errors.append({'code': 'X', 'message': 'later'})
        self.assertEqual(reply['warnings'], ['w'])
        self.assertEqual(reply['errors'], [])
        self.assertIs(reply['data'], data)

    def test_response_marks_any_error_as_failure(self):
        import rtc

        item = {
            'code': 'BAD_ARGUMENTS',
            'message': 'invalid command line arguments',
        }
        reply = rtc.response({}, errors=[item])
        self.assertIs(reply['success'], False)
        self.assertIsNone(reply['run_id'])
        self.assertEqual(reply['errors'], [item])


class EntryPointTests(unittest.TestCase):
    def test_entrypoint_is_an_executable_python_script(self):
        self.assertTrue(ENTRY.read_bytes().startswith(
            b'#!/usr/bin/env python3\n'))
        self.assertTrue(os.access(ENTRY, os.X_OK))

    def test_entrypoint_never_constructs_shell_commands(self):
        source = ENTRY.read_text(encoding='utf-8')
        for forbidden in (
            'subprocess', 'os.system', 'os.popen', 'shell=True', 'eval(', 'exec('
        ):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()

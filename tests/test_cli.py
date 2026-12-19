"""Process-level contract tests for the rtc.py command boundary."""

import json
import os
import tempfile
import unittest
from pathlib import Path

import rtc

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
from rtc import (
    CommandError,
    RtcArgumentParser,
    add_common_arguments,
    main,
    response,
)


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
    if args.kind == 'returned-unknown':
        return response({}, errors=[{
            'code': 'NOT_REGISTERED',
            'message': 'the requested value is not allowed',
        }])
    return response({}, errors=[{
        'code': 'BAD_ARGUMENTS',
        'message': 'the requested value is not allowed',
    }])


def common(args):
    return response({
        'project': args.project,
        'output': args.output,
        'run': args.run,
    })


def noisy(args):
    print('STRAY-STDOUT-NOISE')
    if args.kind == 'raise':
        raise CommandError('STATE_CONFLICT', 'the requested run is unavailable')
    return response({'printed': True})


def surrogate(args):
    return response({'text': 'before-\ud800-after'})


def unicode_reply(args):
    return response({'text': '失败与复核 — café — 😀'})


parser = RtcArgumentParser(prog='rtc-test-harness')
add_common_arguments(parser, defaults=True)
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
             'returned-state', 'returned-input', 'returned-unknown'),
)
fail_parser.set_defaults(handler=fail)

common_parser = commands.add_parser('common')
add_common_arguments(common_parser)
common_parser.set_defaults(handler=common)

noisy_parser = commands.add_parser('noisy')
noisy_parser.add_argument('--kind', choices=('success', 'raise'), default='success')
noisy_parser.set_defaults(handler=noisy)

surrogate_parser = commands.add_parser('surrogate')
surrogate_parser.set_defaults(handler=surrogate)

unicode_parser = commands.add_parser('unicode-reply')
unicode_parser.set_defaults(handler=unicode_reply)

raise SystemExit(main(parser=parser))
'''


# This mimics a later task's extension module: it imports CommandError from
# ``rtc`` while the entry script itself is running as ``__main__``.  The real
# rtc.py source is copied under its own name so that import resolves to it.
EXTENSION_HANDLER = r'''\
from rtc import CommandError


def fail(args):
    if args.kind == 'state':
        raise CommandError('STATE_CONFLICT', 'the requested run is unavailable')
    raise CommandError('IO_ERROR', 'workspace could not be written')
'''


EXTENSION_ENTRY = '''\
def _extension_fail(args):
    from rtc_extension import fail
    return fail(args)


if __name__ == '__main__':
    _extension_parser = RtcArgumentParser(prog='rtc-extension-harness')
    _extension_commands = _extension_parser.add_subparsers(dest='command')
    _extension_commands.required = True
    _extension_fail_parser = _extension_commands.add_parser('ext-fail')
    _extension_fail_parser.add_argument(
        '--kind', choices=('state', 'io'), required=True)
    _extension_fail_parser.set_defaults(handler=_extension_fail)
    raise SystemExit(main(parser=_extension_parser))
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

    def extension_entry(self):
        handler = self.root / 'rtc_extension.py'
        handler.write_text(EXTENSION_HANDLER, encoding='utf-8')
        source = ENTRY.read_text(encoding='utf-8')
        suffix = "if __name__ == '__main__':\n    raise SystemExit(main())\n"
        self.assertTrue(source.endswith(suffix))
        entry = self.root / 'rtc.py'
        entry.write_text(
            source[:-len(suffix)] + EXTENSION_ENTRY, encoding='utf-8')
        return entry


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
        self.assertLessEqual(len(message), rtc.MAX_ERROR_MESSAGE)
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
                    self.assertTrue(
                        0 < len(item['message']) <= rtc.MAX_ERROR_MESSAGE)
                    self.assertNotIn('\n', item['message'])
                    self.assertNotIn('\r', item['message'])


class CommonArgumentTests(CliTestCase):
    def test_common_options_work_before_and_after_the_subcommand(self):
        harness = self.harness()
        expected = {'project': 'P', 'output': 'O', 'run': 'R'}
        for argv in (
            ('common', '--project', 'P', '--output', 'O', '--run', 'R'),
            ('--project', 'P', '--output', 'O', '--run', 'R', 'common'),
        ):
            with self.subTest(argv=argv):
                reply = call_script(self.root, harness, *argv)
                self.assertEqual(reply['data'], expected)

    def test_mixed_positions_and_absent_common_options_keep_parser_defaults(self):
        harness = self.harness()
        reply = call_script(
            self.root, harness, '--project', 'P', 'common', '--run', 'R')
        self.assertEqual(reply['data'], {
            'project': 'P', 'output': None, 'run': 'R'})
        reply = call_script(self.root, harness, 'common')
        self.assertEqual(reply['data'], {
            'project': None, 'output': None, 'run': None})

    def test_duplicates_across_the_subcommand_boundary_are_bad_arguments(self):
        harness = self.harness()
        for argv in (
            ('--run', 'one', 'common', '--run', 'two'),
            ('--project=a', 'common', '--project=b'),
            ('common', '--output', 'a', '--output', 'b'),
        ):
            with self.subTest(argv=argv):
                reply = call_script(self.root, harness, *argv, code=2)
                self.assertEqual(reply['errors'][0]['code'], 'BAD_ARGUMENTS')
                self.assertIn('duplicate', reply['errors'][0]['message'])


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

    def test_stray_handler_prints_do_not_corrupt_success_json(self):
        harness = self.harness()
        proc = invoke(
            self.root, 'noisy', '--kind', 'success', script=harness)
        reply = reply_from(proc, code=0)
        self.assertEqual(proc.stdout.count('\n'), 1)
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
        self.assertEqual(reply['data'], {'printed': True})
        self.assertNotIn('STRAY-STDOUT-NOISE', proc.stdout)

    def test_handler_print_before_raising_does_not_corrupt_error_json(self):
        harness = self.harness()
        proc = invoke(self.root, 'noisy', '--kind', 'raise', script=harness)
        reply = reply_from(proc, code=3)
        self.assertEqual(proc.stdout.count('\n'), 1)
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
        self.assertEqual(
            [item['code'] for item in reply['errors']], ['STATE_CONFLICT'])
        self.assertNotIn('STRAY-STDOUT-NOISE', proc.stdout)

    def test_lone_surrogate_data_is_valid_json_and_exits_zero(self):
        harness = self.harness()
        proc = invoke(self.root, 'surrogate', script=harness)
        self.assertEqual(proc.stderr, '')
        self.assertEqual(proc.stdout.count('\n'), 1)
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)
        self.assertIn('ud800', proc.stdout)
        reply = reply_from(proc, code=0)
        self.assertEqual(
            reply['data'], {'text': 'before-' + chr(0xD800) + '-after'})

    def test_utf8_stdout_does_not_depend_on_the_child_text_locale(self):
        harness = self.harness()
        env = dict(os.environ)
        env.update({'LC_ALL': 'C', 'LANG': 'C', 'PYTHONIOENCODING': 'ascii'})
        proc = invoke(
            self.root, 'unicode-reply', script=harness, env=env)
        reply = reply_from(proc, code=0)
        self.assertEqual(proc.stderr, '')
        self.assertEqual(
            reply['data'], {'text': '失败与复核 — café — 😀'})
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)

    def test_extension_handler_importing_command_error_uses_its_exit_code(self):
        entry = self.extension_entry()
        for kind, code, error_code in (
            ('state', 3, 'STATE_CONFLICT'),
            ('io', 4, 'IO_ERROR'),
        ):
            with self.subTest(kind=kind):
                proc = invoke(
                    self.root, 'ext-fail', '--kind', kind, script=entry)
                self.assertEqual(proc.stderr, '')
                reply = reply_from(proc, code=code)
                self.assertEqual(
                    [item['code'] for item in reply['errors']], [error_code])
                self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)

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

    def test_handler_error_code_outside_the_table_is_internal_failure(self):
        harness = self.harness()
        proc = invoke(
            self.root, 'fail', '--kind', 'returned-unknown', script=harness)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr, '')
        reply = reply_from(proc, code=1)
        self.assertEqual(reply['errors'], [{
            'code': 'INTERNAL_ERROR',
            'message': 'internal error',
        }])
        self.assertEqual(len(decoded_json_documents(proc.stdout)), 1)


class ErrorContractTests(unittest.TestCase):
    def test_error_item_rejects_unknown_or_malformed_codes_and_long_messages(self):
        for code in ('NOT_REGISTERED', 'state_conflict', 'X', ''):
            with self.subTest(code=code), self.assertRaises(ValueError):
                rtc.error_item(code, 'fixed message')
        message = 'x' * rtc.MAX_ERROR_MESSAGE
        self.assertEqual(
            rtc.error_item('STATE_CONFLICT', message)['message'], message)
        with self.assertRaises(ValueError):
            rtc.error_item('STATE_CONFLICT', message + 'x')
        with self.assertRaises(ValueError):
            rtc.error_item('STATE_CONFLICT', 'two\nlines')

    def test_command_error_exit_codes_come_from_the_registered_table(self):
        for code, exit_code in rtc.ERROR_EXIT_CODES.items():
            with self.subTest(code=code):
                error = rtc.CommandError(code, 'fixed message')
                self.assertEqual(error.exit_code, exit_code)
        self.assertEqual(
            rtc.CommandError(
                'STATE_CONFLICT', 'fixed message',
                exit_code=rtc.EXIT_STATE).exit_code,
            rtc.EXIT_STATE)
        with self.assertRaises(ValueError):
            rtc.CommandError(
                'STATE_CONFLICT', 'fixed message', exit_code=rtc.EXIT_IO)
        with self.assertRaises(ValueError):
            rtc.CommandError('NOT_REGISTERED', 'fixed message')

    def test_multiple_errors_use_the_registered_precedence(self):
        def reply(*codes):
            return rtc.response({}, errors=[
                rtc.error_item(code, 'fixed message') for code in codes])

        self.assertEqual(
            rtc.exit_code_for(reply('BAD_ARGUMENTS', 'INTERNAL_ERROR')), 2)
        self.assertEqual(
            rtc.exit_code_for(reply('BAD_ARGUMENTS', 'STATE_CONFLICT')), 3)
        self.assertEqual(
            rtc.exit_code_for(reply('STATE_CONFLICT', 'IO_ERROR')), 4)
        self.assertEqual(
            rtc.exit_code_for(rtc.response({}, errors=[])), 0)
        self.assertEqual(rtc.exit_code_for({'success': False, 'errors': []}), 1)

    def test_output_stream_failure_still_returns_io_error(self):
        class FailingStream:
            def write(self, text):
                raise OSError('SECRET-STREAM-DETAIL')

            def flush(self):
                pass

        parser = rtc.RtcArgumentParser(prog='rtc-test')
        commands = parser.add_subparsers(dest='command')
        commands.required = True
        ok_parser = commands.add_parser('ok')
        ok_parser.set_defaults(handler=lambda args: rtc.response({'ok': True}))
        self.assertEqual(
            rtc.main(['ok'], parser=parser, stdout=FailingStream()),
            rtc.EXIT_IO)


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

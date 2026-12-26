"""Tests for host-side address-offset symbolization of reviewed stack frames."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from symbolize_crash_stack import build_crash_stack


ERROR = '==7==ERROR: AddressSanitizer: stack-overflow on address 0x7ffd0000'
SUMMARY = 'SUMMARY: AddressSanitizer: stack-overflow synthetic-target'
TARGET_MODULE = '/binaries/jq-test'
OTHER_MODULE = '/lib/aarch64-linux-gnu/libother.so.1'


def frame_line(index, module=TARGET_MODULE):
    offset = 0x20000 + index
    return (
        f'    #{index} 0x{0x700000 + index:08x}  '
        f'({module}+0x{offset:x})')


def write_fake_addr2line(directory: Path) -> Path:
    script = directory / 'fake-addr2line'
    script.write_text(
        f'#!{sys.executable}\n'
        'import sys\n'
        'from pathlib import Path\n'
        'if sys.argv[1:] == ["--version"]:\n'
        '    print("fake addr2line 1.2")\n'
        '    raise SystemExit(0)\n'
        'offsets = sys.argv[5:]\n'
        'log = Path(__file__).with_name("args.log")\n'
        'with log.open("a", encoding="utf-8") as handle:\n'
        '    for offset in offsets:\n'
        '        handle.write(offset + "\\n")\n'
        'for offset in offsets:\n'
        '    if offset == "0x20005":\n'
        '        print("??"); print("??:0"); continue\n'
        '    index = int(offset, 16) - 0x20000\n'
        '    print(f"func_{index}")\n'
        '    suffix = " (discriminator 1)" if index == 4 else ""\n'
        '    print(f"/jq-src/src/frame_{index}.c:{index + 10}{suffix}")\n',
        encoding='utf-8')
    script.chmod(0o755)
    return script


class SymbolizeCrashStackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.binary = self.root / 'jq-test-debug'
        self.binary.write_bytes(b'fake debug binary bytes\n')
        self.addr2line = write_fake_addr2line(self.root)

    def log_text(self, total=25):
        lines = ['unrelated preamble', ERROR]
        lines.extend(
            frame_line(index, OTHER_MODULE if index == 0 else TARGET_MODULE)
            for index in range(total))
        lines.extend(['unrelated callback', SUMMARY, ''])
        return '\n'.join(lines)

    def build(self, total=25, **overrides):
        options = {
            'module': TARGET_MODULE,
            'binary': self.binary,
            'addr2line': self.addr2line,
            'source_prefix': '/jq-src/',
            'source_log_ref': 'logs/asan.log',
            'symbolization_ref': 'logs/symbols.json',
        }
        options.update(overrides)
        return build_crash_stack(self.log_text(total), **options)

    def test_builds_head10_tail10_with_only_displayed_target_frames_symbolized(self):
        result = self.build(total=25)
        self.assertEqual(result['layout'], 'head10-tail10-v1')
        self.assertEqual(result['sanitizer'], 'AddressSanitizer')
        self.assertEqual(result['error_type'], 'stack-overflow')
        self.assertEqual(result['total_frames'], 25)
        self.assertEqual(result['omitted_frames'], 5)
        self.assertEqual(len(result['head_frames']), 10)
        self.assertEqual(len(result['tail_frames']), 10)
        self.assertEqual([s['part'] for s in result['source_spans']],
                         ['error', 'head', 'tail', 'summary'])
        self.assertIn('func_1', json.dumps(result))
        annotations = result['source_annotations']
        self.assertEqual(
            [a['frame_number'] for a in annotations],
            [1, 2, 3, 4, 6, 7, 8, 9, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24])
        first = annotations[0]
        self.assertEqual(first['module'], TARGET_MODULE)
        self.assertEqual(first['offset'], '0x20001')
        self.assertEqual(first['function'], 'func_1')
        self.assertEqual(first['path'], 'src/frame_1.c')
        self.assertEqual(first['line'], 11)
        frame_four = next(
            a for a in annotations if a['frame_number'] == 4)
        self.assertEqual(frame_four['path'], 'src/frame_4.c')
        self.assertEqual(frame_four['line'], 14)
        self.assertEqual(annotations[-1]['frame_number'], 24)
        self.assertEqual(result['symbolization'], {
            'tool': 'fake-addr2line',
            'tool_version': 'fake addr2line 1.2',
            'binary_sha256': __import__('hashlib').sha256(
                self.binary.read_bytes()).hexdigest(),
            'source_prefix': '/jq-src/',
            'output_ref': 'logs/symbols.json',
        })
        called = (self.root / 'args.log').read_text(encoding='utf-8').split()
        self.assertEqual(
            called,
            ['0x20001', '0x20002', '0x20003', '0x20004', '0x20005',
             '0x20006',
             '0x20007', '0x20008', '0x20009', '0x2000f', '0x20010',
             '0x20011', '0x20012', '0x20013', '0x20014', '0x20015',
             '0x20016', '0x20017', '0x20018'])
        # Omitted frames and the non-target module were never passed out.
        for excluded in ('0x20000', '0x2000a', '0x2000b', '0x2000c',
                         '0x2000d', '0x2000e'):
            self.assertNotIn(excluded, called)

    def test_source_spans_and_frames_are_exact_source_lines(self):
        result = self.build(total=25)
        lines = self.log_text(25).splitlines()
        for span in result['source_spans']:
            self.assertGreaterEqual(span['start_line'], 1)
            self.assertLessEqual(span['end_line'], len(lines))
            self.assertLessEqual(span['start_line'], span['end_line'])
        for index, frame in enumerate(result['head_frames']):
            self.assertEqual(lines[2 + index], frame)
        for index, frame in enumerate(result['tail_frames']):
            self.assertEqual(lines[2 + 10 + 5 + index], frame)
        # Calling the tool does not alter the source log.
        self.assertIn('unrelated callback', self.log_text(25))

    def test_uses_only_primary_crash_stack_not_secondary_allocation_frames(self):
        lines = [
            ERROR,
            'WRITE of size 1 at 0x1234 thread T0',
            frame_line(0),
            frame_line(1),
            '',
            '0x1234 is located 0 bytes to the right of an 18-byte region',
            'allocated by thread T0 here:',
            frame_line(0),
            frame_line(1),
            '',
            SUMMARY,
        ]
        result = build_crash_stack(
            '\n'.join(lines),
            module=TARGET_MODULE,
            binary=self.binary,
            addr2line=self.addr2line,
            source_prefix='/jq-src/',
            source_log_ref='logs/asan.log',
            symbolization_ref='logs/symbols.json',
        )
        self.assertEqual(result['total_frames'], 2)
        self.assertEqual(result['head_frames'], lines[2:4])
        self.assertEqual(result['tail_frames'], [])
        self.assertEqual(result['source_spans'], [
            {'part': 'error', 'start_line': 1, 'end_line': 1},
            {'part': 'head', 'start_line': 3, 'end_line': 4},
            {'part': 'summary', 'start_line': 11, 'end_line': 11},
        ])
        called = (self.root / 'args.log').read_text(encoding='utf-8').split()
        self.assertEqual(called, ['0x20000', '0x20001'])

    def test_accepts_libfuzzer_buildid_suffix_on_target_frames(self):
        lines = [
            ERROR,
            frame_line(0) + ' (BuildId: abcdef0123456789)',
            frame_line(1) + ' (BuildId: abcdef0123456789)',
            SUMMARY,
        ]
        result = build_crash_stack(
            '\n'.join(lines),
            module=TARGET_MODULE,
            binary=self.binary,
            addr2line=self.addr2line,
            source_prefix='/jq-src/',
            source_log_ref='logs/asan.log',
            symbolization_ref='logs/symbols.json',
        )
        self.assertEqual(result['total_frames'], 2)
        self.assertEqual(result['head_frames'], lines[1:3])
        self.assertEqual(
            [a['frame_number'] for a in result['source_annotations']],
            [0, 1])

    def test_fails_when_no_visible_target_frame_can_be_symbolized(self):
        with self.assertRaisesRegex(ValueError, 'no visible target frame'):
            self.build(module='/binaries/not-present')


if __name__ == '__main__':
    unittest.main()

"""Tests for reviewed sanitizer crash-stack excerpt semantics."""

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import ValidationError


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cli_support import call
from crash_stack import (
    HEAD10_TAIL10_LAYOUT,
    MAX_EXCERPT_BYTES,
    MAX_HEAD_FRAMES,
    MAX_TAIL_FRAMES,
    MAX_V2_HEAD_FRAMES,
    MAX_V2_TAIL_FRAMES,
    format_excerpt,
    frame_layout,
    issue_label,
    validate_record_crash_stack,
)
from intake import validate_document


PREAMBLE = 'unrelated preamble line'
CALLBACK = 'unrelated callback: CALLBACK skip=1'
ERROR_TEXT = (
    '==4242==ERROR: AddressSanitizer: stack-overflow on address 0x7ffd0000')
SUMMARY_TEXT = 'SUMMARY: AddressSanitizer: stack-overflow synthetic-target'
SOURCE_REF = 'logs/asan.log'


def frame_line(index, padding=''):
    return f'    #{index} 0x{index:08x} in synthetic_frame_{index}{padding}'


def _shown_frame_counts(total_frames):
    """Independently compute the plan's 20/10 layout for a synthetic case."""
    if total_frames <= 20:
        return total_frames, 0
    if total_frames <= 30:
        return 20, total_frames - 20
    return 20, 10


def valid_case(total_frames, *, frame_padding=''):
    """Build (crash_stack, dynamic, artifacts) from a synthetic source log."""
    frames = [frame_line(index, frame_padding)
              for index in range(total_frames)]
    lines = [PREAMBLE, ERROR_TEXT, *frames, CALLBACK, SUMMARY_TEXT]
    shown_head, shown_tail = _shown_frame_counts(total_frames)
    omitted = total_frames - shown_head - shown_tail
    head_frames = frames[:shown_head]
    tail_frames = (
        frames[total_frames - shown_tail:] if shown_tail else [])
    error_line = lines.index(ERROR_TEXT) + 1
    head_start = lines.index(head_frames[0]) + 1
    spans = [
        {'part': 'error', 'start_line': error_line,
         'end_line': error_line},
        {'part': 'head', 'start_line': head_start,
         'end_line': head_start + len(head_frames) - 1},
    ]
    if tail_frames:
        tail_start = lines.index(tail_frames[0]) + 1
        spans.append({
            'part': 'tail', 'start_line': tail_start,
            'end_line': tail_start + len(tail_frames) - 1,
        })
    summary_line = lines.index(SUMMARY_TEXT) + 1
    spans.append({
        'part': 'summary', 'start_line': summary_line,
        'end_line': summary_line,
    })
    crash_stack = {
        'sanitizer': 'AddressSanitizer',
        'error_text': ERROR_TEXT,
        'summary_text': SUMMARY_TEXT,
        'head_frames': head_frames,
        'tail_frames': tail_frames,
        'total_frames': total_frames,
        'omitted_frames': omitted,
        'source_log_ref': SOURCE_REF,
        'source_spans': spans,
    }
    dynamic = {
        'collection_status': 'COMPLETED',
        'process_exit_code': 0,
        'target_status': 'COMPLETED',
        'covered': True,
        'related': True,
        'dynamic_verdict': 'REPRODUCED',
        'evidence_conflict': False,
        'coverage': {'level': 'full', 'refs': [SOURCE_REF]},
        'log_refs': [SOURCE_REF],
        'crash_stack': crash_stack,
    }
    artifacts = {
        SOURCE_REF: ('\n'.join(lines) + '\n').encode('utf-8'),
    }
    return crash_stack, dynamic, artifacts


def diagnostic_case(sanitizer, error_text, summary_text, frame='#0 task-0'):
    """Build a one-frame case with caller-supplied diagnostic wording."""
    crash_stack, dynamic, artifacts = valid_case(1)
    lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
    lines[1] = error_text
    lines[2] = frame
    lines[4] = summary_text
    crash_stack.update({
        'sanitizer': sanitizer,
        'error_text': error_text,
        'summary_text': summary_text,
        'head_frames': [frame],
    })
    artifacts = {SOURCE_REF: ('\n'.join(lines) + '\n').encode('utf-8')}
    return crash_stack, dynamic, artifacts


def evidence_record(dynamic):
    return {
        'id': 'EVID-001',
        'finding_id': 'FIND-001',
        'version': 'v1',
        'provenance': {
            'kind': 'DYNAMIC_TEST',
            'source': 'synthetic test fixture',
        },
        'refs': [SOURCE_REF],
        'kind': 'dynamic',
        'dynamic': copy.deepcopy(dynamic),
    }


SYMBOLS_REF = 'logs/symbols.json'
BINARY_SHA256 = 'a' * 64


def v2_frame_line(index, padding=''):
    return (
        f'    #{index} 0x{0x700000 + index:08x}  '
        f'(/binaries/jq-test+0x{0x20000 + index:x}){padding}')


def v2_shown_frame_counts(total_frames):
    if total_frames <= MAX_V2_HEAD_FRAMES:
        return total_frames, 0
    if total_frames <= MAX_V2_HEAD_FRAMES + MAX_V2_TAIL_FRAMES:
        return MAX_V2_HEAD_FRAMES, total_frames - MAX_V2_HEAD_FRAMES
    return MAX_V2_HEAD_FRAMES, MAX_V2_TAIL_FRAMES


def v2_annotation(index):
    return {
        'frame_number': index,
        'module': '/binaries/jq-test',
        'offset': f'0x{0x20000 + index:x}',
        'function': f'frame_{index}',
        'path': f'src/frame_{index:03d}.c',
        'line': index + 10,
    }


def valid_v2_case(total_frames, *, frame_padding=''):
    """Build a reviewed, symbolized head10-tail10-v1 crash stack."""
    frames = [v2_frame_line(index, frame_padding)
              for index in range(total_frames)]
    lines = [PREAMBLE, ERROR_TEXT, *frames, CALLBACK, SUMMARY_TEXT]
    shown_head, shown_tail = v2_shown_frame_counts(total_frames)
    omitted = total_frames - shown_head - shown_tail
    head_frames = frames[:shown_head]
    tail_frames = frames[-shown_tail:] if shown_tail else []
    error_line = lines.index(ERROR_TEXT) + 1
    head_start = lines.index(head_frames[0]) + 1
    spans = [
        {'part': 'error', 'start_line': error_line, 'end_line': error_line},
        {'part': 'head', 'start_line': head_start,
         'end_line': head_start + len(head_frames) - 1},
    ]
    if tail_frames:
        tail_start = lines.index(tail_frames[0]) + 1
        spans.append({'part': 'tail', 'start_line': tail_start,
                      'end_line': tail_start + len(tail_frames) - 1})
    summary_line = lines.index(SUMMARY_TEXT) + 1
    spans.append({'part': 'summary', 'start_line': summary_line,
                  'end_line': summary_line})
    visible_numbers = list(range(len(head_frames)))
    if tail_frames:
        visible_numbers.extend(
            range(total_frames - len(tail_frames), total_frames))
    annotations = [v2_annotation(index) for index in visible_numbers]
    symbolization = {
        'tool': 'addr2line',
        'tool_version': '1.0',
        'binary_sha256': BINARY_SHA256,
        'source_prefix': '/jq-src/',
        'output_ref': SYMBOLS_REF,
    }
    artifacts_text = {
        'tool': symbolization['tool'],
        'tool_version': symbolization['tool_version'],
        'binary_sha256': symbolization['binary_sha256'],
        'source_prefix': symbolization['source_prefix'],
        'frames': copy.deepcopy(annotations),
    }
    crash_stack = {
        'layout': HEAD10_TAIL10_LAYOUT,
        'sanitizer': 'AddressSanitizer',
        'error_type': 'stack-overflow',
        'error_text': ERROR_TEXT,
        'summary_text': SUMMARY_TEXT,
        'head_frames': head_frames,
        'tail_frames': tail_frames,
        'total_frames': total_frames,
        'omitted_frames': omitted,
        'source_log_ref': SOURCE_REF,
        'source_spans': spans,
        'source_annotations': annotations,
        'symbolization': dict(symbolization),
    }
    dynamic = {
        'collection_status': 'COMPLETED',
        'process_exit_code': 1,
        'target_status': 'COMPLETED',
        'covered': True,
        'related': True,
        'dynamic_verdict': 'REPRODUCED',
        'evidence_conflict': False,
        'coverage': {'level': 'full', 'refs': [SOURCE_REF]},
        'log_refs': [SOURCE_REF, SYMBOLS_REF],
        'crash_stack': crash_stack,
    }
    artifacts = {
        SOURCE_REF: ('\n'.join(lines) + '\n').encode('utf-8'),
        SYMBOLS_REF: (json.dumps(artifacts_text, indent=2) + '\n').encode(
            'utf-8'),
    }
    return crash_stack, dynamic, artifacts


def nested_observation(crash_stack=None):
    value = {
        'collection_status': 'COMPLETED',
        'process_exit_code': 0,
        'target_status': 'COMPLETED',
        'covered': True,
        'related': True,
        'dynamic_verdict': 'REPRODUCED',
        'evidence_conflict': False,
        'coverage': {'level': 'full', 'refs': [SOURCE_REF]},
    }
    if crash_stack is not None:
        value['crash_stack'] = copy.deepcopy(crash_stack)
    return value


def _span_for(crash_stack, part):
    return next(span for span in crash_stack['source_spans']
                if span['part'] == part)


def _replace_source_line(artifacts, line_number, text):
    lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
    lines[line_number - 1] = text
    return {SOURCE_REF: ('\n'.join(lines) + '\n').encode('utf-8')}


def _alter_last(text):
    replacement = 'X' if text[-1] != 'X' else 'Y'
    return text[:-1] + replacement


def _selected_texts(crash_stack):
    return [
        crash_stack['error_text'],
        *crash_stack['head_frames'],
        *crash_stack['tail_frames'],
        crash_stack['summary_text'],
    ]


def _selected_byte_count(crash_stack):
    return sum(len(text.encode('utf-8'))
               for text in _selected_texts(crash_stack))


class CrashStackContractCase(unittest.TestCase):
    def assertRejected(self, dynamic, artifacts):
        with self.assertRaisesRegex(ValueError, 'crash_stack provenance'):
            validate_record_crash_stack({'dynamic': dynamic}, artifacts)


class FrameLayoutTests(unittest.TestCase):
    def test_limits_match_the_contract(self):
        self.assertEqual(MAX_HEAD_FRAMES, 20)
        self.assertEqual(MAX_TAIL_FRAMES, 10)
        self.assertEqual(MAX_EXCERPT_BYTES, 16 * 1024)

    def test_layout_boundaries(self):
        expected = {
            1: (1, 0, 0),
            20: (20, 0, 0),
            25: (20, 5, 0),
            30: (20, 10, 0),
            31: (20, 10, 1),
            249: (20, 10, 219),
        }
        for total, layout in expected.items():
            with self.subTest(total=total):
                self.assertEqual(frame_layout(total), layout)

    def test_layout_rejects_booleans_non_integers_and_zero(self):
        for total in (True, False, 0, -1, 1.0, '31', None):
            with self.subTest(total=total):
                with self.assertRaises(ValueError):
                    frame_layout(total)


class ValidExcerptTests(unittest.TestCase):
    def test_valid_excerpt_validates_and_formats(self):
        cs, dynamic, artifacts = valid_case(40)
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        self.assertEqual(frame_layout(40), (20, 10, 10))
        self.assertIn('... 10 frames omitted ...', format_excerpt(cs))

    def test_valid_layout_boundaries_and_formatting(self):
        expected = {
            1: (1, 0, 0),
            20: (20, 0, 0),
            25: (20, 5, 0),
            30: (20, 10, 0),
            31: (20, 10, 1),
            249: (20, 10, 219),
        }
        for total, (shown_head, shown_tail, omitted) in expected.items():
            with self.subTest(total=total):
                cs, dynamic, artifacts = valid_case(total)
                self.assertIsNone(validate_record_crash_stack(
                    {'dynamic': dynamic}, artifacts))
                self.assertEqual(len(cs['head_frames']), shown_head)
                self.assertEqual(len(cs['tail_frames']), shown_tail)
                self.assertEqual(cs['omitted_frames'], omitted)
                text = format_excerpt(cs)
                self.assertIn(cs['error_text'], text)
                self.assertIn(cs['head_frames'][0], text)
                self.assertIn(cs['summary_text'], text)
                if shown_tail:
                    self.assertIn(cs['head_frames'][-1], text)
                    self.assertIn(cs['tail_frames'][0], text)
                    self.assertIn(cs['tail_frames'][-1], text)
                if omitted:
                    self.assertIn(f'... {omitted} frames omitted ...', text)
                else:
                    self.assertNotIn('frames omitted', text)

    def test_format_excerpt_keeps_exact_order_with_a_localized_marker(self):
        cs, dynamic, artifacts = valid_case(249)
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        text = format_excerpt(
            cs, omitted_label='…… 省略 {count} 帧 ……')
        lines = text.splitlines()
        self.assertEqual(lines[0], cs['error_text'])
        self.assertEqual(lines[1:21], cs['head_frames'])
        self.assertEqual(lines[21], '…… 省略 219 帧 ……')
        self.assertEqual(lines[22:32], cs['tail_frames'])
        self.assertEqual(lines[-1], cs['summary_text'])

    def test_excerpt_is_optional_for_validation_and_schema(self):
        _, dynamic, _ = valid_case(40)
        del dynamic['crash_stack']
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, {}))
        self.assertIsNone(validate_document('evidence',
                                            evidence_record(dynamic)))

    def test_crlf_source_lines_are_split_on_ordinary_boundaries(self):
        _, dynamic, artifacts = valid_case(25)
        artifacts[SOURCE_REF] = artifacts[SOURCE_REF].replace(
            b'\n', b'\r\n')
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))


class V2ExcerptTests(unittest.TestCase):
    def test_layout_boundaries_and_legacy_default(self):
        self.assertEqual(HEAD10_TAIL10_LAYOUT, 'head10-tail10-v1')
        self.assertEqual((MAX_V2_HEAD_FRAMES, MAX_V2_TAIL_FRAMES), (10, 10))
        expected = {
            1: (1, 0, 0), 10: (10, 0, 0), 11: (10, 1, 0),
            20: (10, 10, 0), 21: (10, 10, 1), 40: (10, 10, 20),
            256: (10, 10, 236),
        }
        for total, counts in expected.items():
            with self.subTest(total=total):
                self.assertEqual(
                    frame_layout(total, layout=HEAD10_TAIL10_LAYOUT), counts)
        self.assertEqual(frame_layout(40), (20, 10, 10))
        for bad in ('unknown', '', 'head20-v1', 7):
            with self.subTest(layout=bad):
                with self.assertRaises(ValueError):
                    frame_layout(40, layout=bad)

    def test_valid_symbolized_excerpt_validates_and_formats(self):
        for total in (1, 10, 11, 20, 21, 40, 256):
            with self.subTest(total=total):
                cs, dynamic, artifacts = valid_v2_case(total)
                self.assertIsNone(validate_record_crash_stack(
                    {'dynamic': dynamic}, artifacts))
                self.assertEqual(issue_label(cs),
                                 'AddressSanitizer: stack-overflow')
                text = format_excerpt(cs)
                lines = text.splitlines()
                self.assertEqual(lines[0], cs['error_text'])
                self.assertEqual(lines[-1], cs['summary_text'])
                self.assertEqual(
                    cs['head_frames'][0],
                    lines[1].split('  ->  ')[0])
                self.assertIn(
                    cs['head_frames'][0]
                    + '  ->  frame_0 (src/frame_000.c:10)', lines)
                if cs['tail_frames']:
                    first = cs['total_frames'] - len(cs['tail_frames'])
                    tail_line = (
                        cs['tail_frames'][0]
                        + f'  ->  frame_{first} '
                        + f'(src/frame_{first:03d}.c:{first + 10})')
                    self.assertIn(tail_line, lines)
                if cs['omitted_frames']:
                    self.assertIn(
                        f'... {cs["omitted_frames"]} frames omitted ...',
                        text)
                else:
                    self.assertNotIn('frames omitted', text)

    def test_valid_v2_log_may_include_secondary_allocation_stack(self):
        crash_stack, dynamic, artifacts = valid_v2_case(25)
        lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
        summary_index = lines.index(SUMMARY_TEXT)
        secondary = [
            '',
            '0x1234 is located 0 bytes to the right of an 18-byte region',
            'allocated by thread T0 here:',
            v2_frame_line(0),
            v2_frame_line(1),
            '',
        ]
        lines[summary_index:summary_index] = secondary
        summary_line = lines.index(SUMMARY_TEXT) + 1
        crash_stack['source_spans'][-1] = {
            'part': 'summary', 'start_line': summary_line,
            'end_line': summary_line,
        }
        artifacts[SOURCE_REF] = (
            '\n'.join(lines) + '\n').encode('utf-8')
        self.assertIsNone(validate_record_crash_stack(
            {'dynamic': dynamic}, artifacts))

    def test_valid_v2_frames_may_have_libfuzzer_buildid_suffix(self):
        crash_stack, dynamic, artifacts = valid_v2_case(25)
        lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
        for index, line in enumerate(lines):
            if line.startswith('    #'):
                lines[index] = line + ' (BuildId: abcdef0123456789)'
        crash_stack['head_frames'] = [
            frame + ' (BuildId: abcdef0123456789)'
            for frame in crash_stack['head_frames']
        ]
        crash_stack['tail_frames'] = [
            frame + ' (BuildId: abcdef0123456789)'
            for frame in crash_stack['tail_frames']
        ]
        artifacts[SOURCE_REF] = (
            '\n'.join(lines) + '\n').encode('utf-8')
        self.assertIsNone(validate_record_crash_stack(
            {'dynamic': dynamic}, artifacts))

    def _assert_rejected(self, dynamic, artifacts):
        with self.assertRaisesRegex(
                ValueError, 'crash_stack provenance'):
            validate_record_crash_stack({'dynamic': dynamic}, artifacts)

    def test_v2_requires_layout_error_type_annotations_and_symbolization(self):
        for field in ('layout', 'error_type', 'source_annotations',
                      'symbolization'):
            with self.subTest(field=field):
                _, dynamic, artifacts = valid_v2_case(40)
                del dynamic['crash_stack'][field]
                self._assert_rejected(dynamic, artifacts)
        for field, value in (
            ('layout', 'head20-v1'),
            ('error_type', 'use-after-free'),
            ('error_type', ''),
        ):
            with self.subTest(field=field, value=value):
                crash, dynamic, artifacts = valid_v2_case(40)
                crash[field] = value
                self._assert_rejected(dynamic, artifacts)
        for field in ('source_annotations', 'symbolization', 'error_type',
                      'layout'):
            with self.subTest(legacy_extra=field):
                crash, dynamic, artifacts = valid_case(40)
                if field == 'source_annotations':
                    crash[field] = [v2_annotation(0)]
                elif field == 'symbolization':
                    crash[field] = valid_v2_case(40)[0]['symbolization']
                elif field == 'error_type':
                    crash[field] = 'stack-overflow'
                else:
                    crash[field] = HEAD10_TAIL10_LAYOUT
                self._assert_rejected(dynamic, artifacts)

    def test_v2_bounds_and_annotation_contract(self):
        for field in ('head_frames', 'tail_frames'):
            with self.subTest(too_many=field):
                crash, dynamic, artifacts = valid_v2_case(40)
                crash[field].append(v2_frame_line(999))
                self._assert_rejected(dynamic, artifacts)

        annotation_mutations = {
            'empty annotations': lambda cs: cs.__setitem__(
                'source_annotations', []),
            'non-array annotations': lambda cs: cs.__setitem__(
                'source_annotations', 'annotations'),
            'missing frame_number': lambda cs: cs['source_annotations'][0].pop(
                'frame_number'),
            'unknown frame_number': lambda cs: cs['source_annotations'][0].__setitem__(
                'frame_number', 25),
            'duplicate frame_number': lambda cs: cs['source_annotations'][1].__setitem__(
                'frame_number', 0),
            'boolean frame_number': lambda cs: cs['source_annotations'][0].__setitem__(
                'frame_number', True),
            'empty module': lambda cs: cs['source_annotations'][0].__setitem__(
                'module', ''),
            'wrong module': lambda cs: cs['source_annotations'][0].__setitem__(
                'module', '/binaries/other'),
            'wrong offset': lambda cs: cs['source_annotations'][0].__setitem__(
                'offset', '0xffff'),
            'bad offset syntax': lambda cs: cs['source_annotations'][0].__setitem__(
                'offset', '163618'),
            'empty function': lambda cs: cs['source_annotations'][0].__setitem__(
                'function', ''),
            'multi-line function': lambda cs: cs['source_annotations'][0].__setitem__(
                'function', 'one\ntwo'),
            'absolute path': lambda cs: cs['source_annotations'][0].__setitem__(
                'path', '/src/frame_000.c'),
            'traversal path': lambda cs: cs['source_annotations'][0].__setitem__(
                'path', '../src/frame_000.c'),
            'backslash path': lambda cs: cs['source_annotations'][0].__setitem__(
                'path', 'src\\frame_000.c'),
            'zero line': lambda cs: cs['source_annotations'][0].__setitem__(
                'line', 0),
            'boolean line': lambda cs: cs['source_annotations'][0].__setitem__(
                'line', True),
            'extra annotation key': lambda cs: cs['source_annotations'][0].__setitem__(
                'extra', 1),
        }
        for name, mutation in annotation_mutations.items():
            with self.subTest(annotation=name):
                crash, dynamic, artifacts = valid_v2_case(40)
                mutation(crash)
                self._assert_rejected(dynamic, artifacts)

    def test_symbolization_metadata_and_artifact_must_agree(self):
        mutations = {
            'missing tool': lambda cs: cs['symbolization'].pop('tool'),
            'missing tool_version': lambda cs: cs['symbolization'].pop(
                'tool_version'),
            'missing binary_sha256': lambda cs: cs['symbolization'].pop(
                'binary_sha256'),
            'missing source_prefix': lambda cs: cs['symbolization'].pop(
                'source_prefix'),
            'missing output_ref': lambda cs: cs['symbolization'].pop(
                'output_ref'),
            'extra symbolization key': lambda cs: cs['symbolization'].__setitem__(
                'extra', 1),
            'short binary hash': lambda cs: cs['symbolization'].__setitem__(
                'binary_sha256', 'abc'),
            'empty source_prefix': lambda cs: cs['symbolization'].__setitem__(
                'source_prefix', ''),
            'output_ref not declared': lambda cs: cs['symbolization'].__setitem__(
                'output_ref', 'logs/other.json'),
        }
        for name, mutation in mutations.items():
            with self.subTest(symbolization=name):
                crash, dynamic, artifacts = valid_v2_case(40)
                mutation(crash)
                self._assert_rejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_v2_case(40)
        artifacts.pop(SYMBOLS_REF)
        self._assert_rejected(dynamic, artifacts)
        _, dynamic, artifacts = valid_v2_case(40)
        artifacts[SYMBOLS_REF] = b'{not json'
        self._assert_rejected(dynamic, artifacts)
        for change in (
            lambda doc: doc.__setitem__('tool', 'llvm-symbolizer'),
            lambda doc: doc.__setitem__('tool_version', 'other'),
            lambda doc: doc.__setitem__('binary_sha256', 'b' * 64),
            lambda doc: doc.__setitem__('source_prefix', '/other/'),
            lambda doc: doc.__setitem__('frames', doc['frames'][:-1]),
            lambda doc: doc['frames'][0].__setitem__('line', 999),
            lambda doc: doc['frames'][0].__setitem__('extra', 1),
            lambda doc: doc.pop('frames'),
            lambda doc: doc.__setitem__('extra', 1),
        ):
            with self.subTest(artifact_change=change):
                _, dynamic, artifacts = valid_v2_case(40)
                doc = json.loads(artifacts[SYMBOLS_REF].decode('utf-8'))
                change(doc)
                artifacts[SYMBOLS_REF] = (json.dumps(doc) + '\n').encode(
                    'utf-8')
                self._assert_rejected(dynamic, artifacts)

    def test_v2_schema_accepts_and_rejects_structural_errors(self):
        _, dynamic, _ = valid_v2_case(40)
        self.assertIsNone(validate_document(
            'evidence', evidence_record(dynamic)))
        mutations = {
            'annotation extra key': lambda cs: cs['source_annotations'][0].__setitem__(
                'extra', 1),
            'annotation string frame number': lambda cs: cs['source_annotations'][0].__setitem__(
                'frame_number', '0'),
            'symbolization bad hash': lambda cs: cs['symbolization'].__setitem__(
                'binary_sha256', 'not-a-hash'),
            'source_annotations scalar': lambda cs: cs.__setitem__(
                'source_annotations', 'x'),
            'error_type integer': lambda cs: cs.__setitem__('error_type', 1),
            'unknown layout': lambda cs: cs.__setitem__('layout', 'v9'),
        }
        for name, mutation in mutations.items():
            with self.subTest(name=name):
                _, dynamic, _ = valid_v2_case(40)
                mutation(dynamic['crash_stack'])
                with self.assertRaises(ValidationError):
                    validate_document('evidence', evidence_record(dynamic))


class SchemaTests(unittest.TestCase):
    def test_schema_accepts_a_valid_optional_crash_stack(self):
        _, dynamic, _ = valid_case(40)
        self.assertIsNone(validate_document('evidence',
                                            evidence_record(dynamic)))

    def test_schema_rejects_malformed_crash_stack_fields(self):
        def set_value(key, value):
            return lambda cs: cs.__setitem__(key, value)

        mutations = {
            'missing sanitizer': lambda cs: cs.pop('sanitizer'),
            'missing error_text': lambda cs: cs.pop('error_text'),
            'missing summary_text': lambda cs: cs.pop('summary_text'),
            'missing head_frames': lambda cs: cs.pop('head_frames'),
            'missing tail_frames': lambda cs: cs.pop('tail_frames'),
            'missing total_frames': lambda cs: cs.pop('total_frames'),
            'missing omitted_frames': lambda cs: cs.pop('omitted_frames'),
            'missing source_log_ref': lambda cs: cs.pop('source_log_ref'),
            'missing source_spans': lambda cs: cs.pop('source_spans'),
            'extra crash_stack key': set_value('extra', 1),
            'crash_stack is scalar': 'scalar',
            'empty sanitizer': set_value('sanitizer', ''),
            'non-string sanitizer': set_value('sanitizer', 7),
            'empty error_text': set_value('error_text', ''),
            'empty summary_text': set_value('summary_text', ''),
            'empty head_frames': set_value('head_frames', []),
            'non-array head_frames': set_value('head_frames', 'frames'),
            'too many head_frames': lambda cs: cs['head_frames'].append(
                frame_line(999)),
            'non-string head frame': lambda cs: cs['head_frames'].__setitem__(
                0, 1),
            'non-array tail_frames': set_value('tail_frames', 'frames'),
            'too many tail_frames': lambda cs: cs['tail_frames'].append(
                frame_line(999)),
            'non-string tail frame': lambda cs: cs['tail_frames'].__setitem__(
                0, 1),
            'string total_frames': set_value('total_frames', '40'),
            'boolean total_frames': set_value('total_frames', True),
            'zero total_frames': set_value('total_frames', 0),
            'negative omitted_frames': set_value('omitted_frames', -1),
            'boolean omitted_frames': set_value('omitted_frames', True),
            'string omitted_frames': set_value('omitted_frames', '10'),
            'empty source_log_ref': set_value('source_log_ref', ''),
            'numeric source_log_ref': set_value('source_log_ref', 7),
            'non-array source_spans': set_value('source_spans', 'spans'),
            'missing span part': lambda cs: cs['source_spans'][0].pop('part'),
            'extra span key': lambda cs: cs['source_spans'][0].__setitem__(
                'extra', 1),
            'invalid span part': lambda cs: cs['source_spans'][0].__setitem__(
                'part', 'other'),
            'zero start_line': lambda cs: cs['source_spans'][0].__setitem__(
                'start_line', 0),
            'boolean start_line': lambda cs: cs['source_spans'][0].__setitem__(
                'start_line', True),
            'string start_line': lambda cs: cs['source_spans'][0].__setitem__(
                'start_line', '2'),
            'string end_line': lambda cs: cs['source_spans'][0].__setitem__(
                'end_line', '2'),
            'boolean end_line': lambda cs: cs['source_spans'][0].__setitem__(
                'end_line', True),
        }
        for name, mutation in mutations.items():
            with self.subTest(name=name):
                _, dynamic, _ = valid_case(40)
                crash_stack = dynamic['crash_stack']
                if isinstance(mutation, str):
                    dynamic['crash_stack'] = mutation
                else:
                    mutation(crash_stack)
                with self.assertRaises(ValidationError):
                    validate_document('evidence', evidence_record(dynamic))


class ProvenanceGateTests(CrashStackContractCase):
    def test_verdict_and_relationship_gates(self):
        for changes in (
            {'dynamic_verdict': 'INCONCLUSIVE'},
            {'dynamic_verdict': 'NOT_REPRODUCED'},
            {'related': False},
            {'related': None},
        ):
            with self.subTest(changes=changes):
                _, dynamic, artifacts = valid_case(40)
                dynamic.update(changes)
                self.assertRejected(dynamic, artifacts)

    def test_source_ref_must_be_declared_and_archived(self):
        _, dynamic, artifacts = valid_case(40)
        dynamic['log_refs'] = ['logs/other.log']
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        artifacts.pop(SOURCE_REF)
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        artifacts = {'logs/other.log': artifacts[SOURCE_REF]}
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        artifacts[SOURCE_REF] = 'not bytes'
        self.assertRejected(dynamic, artifacts)

    def test_invalid_utf8_source_is_rejected(self):
        _, dynamic, artifacts = valid_case(40)
        artifacts[SOURCE_REF] = b'\xff\xfe\xfd\xfa'
        self.assertRejected(dynamic, artifacts)


class SpanTests(CrashStackContractCase):
    def test_span_bounds_must_be_in_range_ordered_and_forward(self):
        _, dynamic, artifacts = valid_case(40)
        source_line_count = len(
            artifacts[SOURCE_REF].decode('utf-8').splitlines())
        dynamic['crash_stack']['source_spans'][-1]['end_line'] = (
            source_line_count + 1)
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        summary = _span_for(dynamic['crash_stack'], 'summary')
        summary['start_line'] = summary['end_line'] + 1
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        error = _span_for(crash_stack, 'error')
        head = _span_for(crash_stack, 'head')
        head['start_line'] = error['start_line']
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        head = _span_for(dynamic['crash_stack'], 'head')
        head['end_line'] -= 1
        self.assertRejected(dynamic, artifacts)

    def test_span_roles_must_be_unique_ordered_and_complete(self):
        def duplicate(cs):
            cs['source_spans'][2]['part'] = 'head'

        def misordered(cs):
            cs['source_spans'][1], cs['source_spans'][2] = (
                cs['source_spans'][2], cs['source_spans'][1])

        def extra(cs):
            cs['source_spans'].append({
                'part': 'extra',
                'start_line': 1,
                'end_line': 1,
            })

        def missing_tail(cs):
            del cs['source_spans'][2]

        for name, mutate in (
            ('duplicate role', duplicate),
            ('misordered roles', misordered),
            ('extra role', extra),
            ('missing tail role', missing_tail),
        ):
            with self.subTest(name=name):
                _, dynamic, artifacts = valid_case(40)
                mutate(dynamic['crash_stack'])
                self.assertRejected(dynamic, artifacts)


class ContentMismatchTests(CrashStackContractCase):
    def test_one_altered_character_in_any_selected_text_is_rejected(self):
        mutations = {
            'error': lambda cs: cs.__setitem__(
                'error_text', _alter_last(cs['error_text'])),
            'head': lambda cs: cs['head_frames'].__setitem__(
                0, _alter_last(cs['head_frames'][0])),
            'tail': lambda cs: cs['tail_frames'].__setitem__(
                0, _alter_last(cs['tail_frames'][0])),
            'summary': lambda cs: cs.__setitem__(
                'summary_text', _alter_last(cs['summary_text'])),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                _, dynamic, artifacts = valid_case(40)
                mutate(dynamic['crash_stack'])
                self.assertRejected(dynamic, artifacts)

    def test_error_and_summary_must_each_be_one_single_line_string(self):
        mutations = {
            'error newline': lambda cs: cs.__setitem__(
                'error_text', cs['error_text'] + '\n' + cs['head_frames'][0]),
            'summary newline': lambda cs: cs.__setitem__(
                'summary_text',
                cs['summary_text'] + '\n' + cs['head_frames'][0]),
            'head newline': lambda cs: cs['head_frames'].__setitem__(
                0, cs['head_frames'][0] + '\n' + cs['head_frames'][1]),
            'tail carriage return': lambda cs: cs['tail_frames'].__setitem__(
                0, cs['tail_frames'][0] + '\r' + cs['tail_frames'][1]),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                _, dynamic, artifacts = valid_case(40)
                mutate(dynamic['crash_stack'])
                self.assertRejected(dynamic, artifacts)

    def test_lone_cr_and_unicode_separators_cannot_sit_inside_one_line(self):
        boundaries = ('\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\x85',
                      '\u2028', '\u2029')
        for boundary in boundaries:
            with self.subTest(boundary=repr(boundary)):
                self.assertEqual(
                    len(('left' + boundary + 'right').splitlines()), 2)
                for field in ('error_text', 'summary_text'):
                    _, dynamic, artifacts = valid_case(40)
                    crash_stack = dynamic['crash_stack']
                    crash_stack[field] += boundary + 'injected'
                    self.assertRejected(dynamic, artifacts)
                for field in ('head_frames', 'tail_frames'):
                    _, dynamic, artifacts = valid_case(40)
                    crash_stack = dynamic['crash_stack']
                    crash_stack[field][0] += boundary + 'injected'
                    self.assertRejected(dynamic, artifacts)


class FrameSequenceTests(CrashStackContractCase):
    def test_head_and_tail_numbers_must_be_consecutive(self):
        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        head = _span_for(crash_stack, 'head')
        skipped = frame_line(2)
        crash_stack['head_frames'][1] = skipped
        artifacts = _replace_source_line(
            artifacts, head['start_line'] + 1, skipped)
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        tail = _span_for(crash_stack, 'tail')
        out_of_order = frame_line(31)
        crash_stack['tail_frames'][0] = out_of_order
        artifacts = _replace_source_line(
            artifacts, tail['start_line'], out_of_order)
        self.assertRejected(dynamic, artifacts)

    def test_a_frame_must_have_a_number_and_trailing_whitespace(self):
        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        head = _span_for(crash_stack, 'head')
        malformed = crash_stack['head_frames'][0].replace('#0 ', '#0x', 1)
        crash_stack['head_frames'][0] = malformed
        artifacts = _replace_source_line(
            artifacts, head['start_line'], malformed)
        self.assertRejected(dynamic, artifacts)

    def test_frame_labels_are_exact_ascii_decimal_text(self):
        def relabel(frame, old_number, label):
            return frame.replace(f'#{old_number} ', f'#{label} ', 1)

        for part, old_number in (('head', 0), ('tail', 30)):
            for label in ('00', '٠', '９', '9' * 5000):
                with self.subTest(part=part, label=label[:20]):
                    _, dynamic, artifacts = valid_case(40)
                    crash_stack = dynamic['crash_stack']
                    span = _span_for(crash_stack, part)
                    frames = crash_stack[part + '_frames']
                    changed = relabel(
                        frames[0], old_number, label)
                    self.assertNotEqual(changed, frames[0])
                    frames[0] = changed
                    artifacts = _replace_source_line(
                        artifacts, span['start_line'], changed)
                    self.assertRejected(dynamic, artifacts)

        for label in ('020', '٠', '9' * 5000):
            with self.subTest(part='gap', label=label[:20]):
                _, dynamic, artifacts = valid_case(40)
                crash_stack = dynamic['crash_stack']
                gap_line = _span_for(crash_stack, 'head')['end_line'] + 1
                changed = relabel(frame_line(20), 20, label)
                artifacts = _replace_source_line(artifacts, gap_line, changed)
                self.assertRejected(dynamic, artifacts)

    def test_the_gap_must_contain_exactly_the_omitted_consecutive_frames(self):
        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        head = _span_for(crash_stack, 'head')
        first_gap_line = head['end_line'] + 1
        artifacts = _replace_source_line(
            artifacts, first_gap_line, 'callback injected into the gap')
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        first_gap_line = _span_for(crash_stack, 'head')['end_line'] + 1
        artifacts = _replace_source_line(
            artifacts, first_gap_line, frame_line(21))
        self.assertRejected(dynamic, artifacts)

    def test_tail_must_be_adjacent_when_no_frames_are_omitted(self):
        _, dynamic, artifacts = valid_case(25)
        crash_stack = dynamic['crash_stack']
        head = _span_for(crash_stack, 'head')
        source_lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
        source_lines.insert(
            head['end_line'], 'unrelated line inserted before the tail')
        artifacts = {
            SOURCE_REF: ('\n'.join(source_lines) + '\n').encode('utf-8')}
        for part in ('tail', 'summary'):
            span = _span_for(crash_stack, part)
            span['start_line'] += 1
            span['end_line'] += 1
        self.assertRejected(dynamic, artifacts)

    def test_uncited_frames_outside_the_cited_spans_are_rejected(self):
        # Claim 20 frames while leaving the real #20..#24 frames uncited.
        _, dynamic, artifacts = valid_case(25)
        crash_stack = dynamic['crash_stack']
        crash_stack['total_frames'] = 20
        crash_stack['tail_frames'] = []
        crash_stack['omitted_frames'] = 0
        crash_stack['source_spans'] = [
            span for span in crash_stack['source_spans']
            if span['part'] != 'tail'
        ]
        self.assertRejected(dynamic, artifacts)

        # A frame line before the head span is uncited too.
        _, dynamic, artifacts = valid_case(25)
        crash_stack = dynamic['crash_stack']
        source_lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
        head = _span_for(crash_stack, 'head')
        source_lines.insert(head['start_line'] - 1, frame_line(99))
        artifacts = {
            SOURCE_REF: ('\n'.join(source_lines) + '\n').encode('utf-8')}
        for part in ('head', 'tail', 'summary'):
            span = _span_for(crash_stack, part)
            span['start_line'] += 1
            span['end_line'] += 1
        self.assertRejected(dynamic, artifacts)

        # An extra frame line after the tail and before SUMMARY is uncited.
        _, dynamic, artifacts = valid_case(25)
        crash_stack = dynamic['crash_stack']
        tail = _span_for(crash_stack, 'tail')
        source_lines = artifacts[SOURCE_REF].decode('utf-8').splitlines()
        source_lines.insert(tail['end_line'], frame_line(25))
        artifacts = {
            SOURCE_REF: ('\n'.join(source_lines) + '\n').encode('utf-8')}
        summary = _span_for(crash_stack, 'summary')
        summary['start_line'] += 1
        summary['end_line'] += 1
        self.assertRejected(dynamic, artifacts)


class CountTests(CrashStackContractCase):
    def test_counts_must_match_the_layout_and_totals(self):
        mutations = {
            'wrong total': lambda cs: cs.__setitem__('total_frames', 41),
            'wrong omitted count': lambda cs: cs.__setitem__(
                'omitted_frames', 11),
            'tail without omitted count': lambda cs: cs.__setitem__(
                'omitted_frames', 0),
            'short head count': lambda cs: cs['head_frames'].pop(),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                _, dynamic, artifacts = valid_case(40)
                mutate(dynamic['crash_stack'])
                self.assertRejected(dynamic, artifacts)

    def test_selected_text_is_capped_in_utf8_bytes(self):
        base, _, _ = valid_case(1)
        padding = MAX_EXCERPT_BYTES - _selected_byte_count(base)
        crash_stack, dynamic, artifacts = valid_case(
            1, frame_padding='x' * padding)
        self.assertEqual(
            _selected_byte_count(crash_stack), MAX_EXCERPT_BYTES)
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))

        crash_stack, dynamic, artifacts = valid_case(
            1, frame_padding='x' * (padding + 1))
        self.assertGreater(
            _selected_byte_count(crash_stack), MAX_EXCERPT_BYTES)
        self.assertRejected(dynamic, artifacts)

        non_ascii = 'é' * ((padding // 2) + 1)
        crash_stack, dynamic, artifacts = valid_case(
            1, frame_padding=non_ascii)
        self.assertLess(
            sum(len(text) for text in _selected_texts(crash_stack)),
            MAX_EXCERPT_BYTES)
        self.assertGreater(
            _selected_byte_count(crash_stack), MAX_EXCERPT_BYTES)
        self.assertRejected(dynamic, artifacts)


class DiagnosticTextTests(CrashStackContractCase):
    def _replace_diagnostic(self, crash_stack, artifacts, field, part, text):
        crash_stack[field] = text
        span = _span_for(crash_stack, part)
        return _replace_source_line(artifacts, span['start_line'], text)

    def test_error_text_must_be_a_sanitizer_error_diagnostic(self):
        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        artifacts = self._replace_diagnostic(
            crash_stack, artifacts, 'error_text', 'error',
            'ERROR: ordinary failure without a sanitizer')
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        artifacts = self._replace_diagnostic(
            crash_stack, artifacts, 'error_text', 'error',
            'AddressSanitizer: stack-overflow on address 0x7ffd0000')
        self.assertRejected(dynamic, artifacts)

    def test_summary_must_start_with_summary_and_name_the_sanitizer(self):
        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        artifacts = self._replace_diagnostic(
            crash_stack, artifacts, 'summary_text', 'summary',
            'SUMMARY: MemorySanitizer: stack-overflow synthetic-target')
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        crash_stack = dynamic['crash_stack']
        artifacts = self._replace_diagnostic(
            crash_stack, artifacts, 'summary_text', 'summary',
            'AddressSanitizer: stack-overflow synthetic-target')
        self.assertRejected(dynamic, artifacts)

    def test_ordinary_or_embedded_error_diagnostics_are_rejected(self):
        rejected = (
            ('parser', 'WARN ERROR: parser: unexpected token',
             'SUMMARY: parser completed'),
            ('AddressSanitizer',
             'preamble ==4242==ERROR: AddressSanitizer: stack-overflow',
             SUMMARY_TEXT),
            ('AddressSanitizer',
             ' ==4242==ERROR: AddressSanitizer: stack-overflow',
             SUMMARY_TEXT),
            ('AddressSanitizer',
             'WARN ERROR: AddressSanitizer: stack-overflow',
             SUMMARY_TEXT),
            ('AddressSanitizer',
             '==abc==ERROR: AddressSanitizer: stack-overflow',
             SUMMARY_TEXT),
        )
        for sanitizer, error_text, summary_text in rejected:
            with self.subTest(error_text=error_text):
                _, dynamic, artifacts = diagnostic_case(
                    sanitizer, error_text, summary_text)
                self.assertRejected(dynamic, artifacts)

    def test_sanitizer_name_must_be_an_exact_allowed_family(self):
        for sanitizer in (
                'NotAddressSanitizer', 'AddressSanitizerExtra',
                'addresssanitizer', 'parser'):
            with self.subTest(sanitizer=sanitizer):
                crash_stack, dynamic, artifacts = diagnostic_case(
                    sanitizer,
                    f'==4242==ERROR: {sanitizer}: stack-overflow',
                    f'SUMMARY: {sanitizer}: stack-overflow')
                self.assertEqual(crash_stack['sanitizer'], sanitizer)
                self.assertRejected(dynamic, artifacts)

    def test_error_diagnostic_must_name_the_exact_sanitizer(self):
        for error_text in (
                '==4242==ERROR: AddressSanitizerExtra: stack-overflow',
                '==4242==ERROR: NotAddressSanitizer: stack-overflow'):
            with self.subTest(error_text=error_text):
                _, dynamic, artifacts = diagnostic_case(
                    'AddressSanitizer', error_text, SUMMARY_TEXT)
                self.assertRejected(dynamic, artifacts)

    def test_summary_must_start_with_the_exact_sanitizer_diagnostic(self):
        for summary_text in (
                'SUMMARY: NotAddressSanitizer: stack-overflow',
                'SUMMARY: AddressSanitizerExtra: stack-overflow',
                'SUMMARY:AddressSanitizer: stack-overflow',
                'preamble SUMMARY: AddressSanitizer: stack-overflow'):
            with self.subTest(summary_text=summary_text):
                _, dynamic, artifacts = diagnostic_case(
                    'AddressSanitizer', ERROR_TEXT, summary_text)
                self.assertRejected(dynamic, artifacts)

    def test_known_warning_family_and_unprefixed_error_are_allowed(self):
        _, dynamic, artifacts = diagnostic_case(
            'ThreadSanitizer',
            '==4242==WARNING: ThreadSanitizer: data race',
            'SUMMARY: ThreadSanitizer: data race')
        self.assertIsNone(validate_record_crash_stack(
            {'dynamic': dynamic}, artifacts))

        _, dynamic, artifacts = diagnostic_case(
            'AddressSanitizer',
            'ERROR: AddressSanitizer: stack-overflow on address 0x0',
            SUMMARY_TEXT)
        self.assertIsNone(validate_record_crash_stack(
            {'dynamic': dynamic}, artifacts))

    def test_unadvertised_secondary_families_are_rejected(self):
        for sanitizer in ('LeakSanitizer', 'UndefinedBehaviorSanitizer'):
            with self.subTest(sanitizer=sanitizer):
                _, dynamic, artifacts = diagnostic_case(
                    sanitizer,
                    'ERROR: %s: synthetic diagnostic' % sanitizer,
                    'SUMMARY: %s: synthetic diagnostic' % sanitizer)
                self.assertRejected(dynamic, artifacts)

    def test_sanitizer_name_must_be_nonempty_and_match_both_lines(self):
        for sanitizer in ('', '   ', 'MemorySanitizer'):
            with self.subTest(sanitizer=sanitizer):
                _, dynamic, artifacts = valid_case(40)
                dynamic['crash_stack']['sanitizer'] = sanitizer
                self.assertRejected(dynamic, artifacts)


class InvalidShapeTests(CrashStackContractCase):
    def test_missing_and_extra_keys_are_rejected(self):
        for key in (
            'sanitizer', 'error_text', 'summary_text', 'head_frames',
            'tail_frames', 'total_frames', 'omitted_frames',
            'source_log_ref', 'source_spans',
        ):
            with self.subTest(missing=key):
                _, dynamic, artifacts = valid_case(40)
                del dynamic['crash_stack'][key]
                self.assertRejected(dynamic, artifacts)
        _, dynamic, artifacts = valid_case(40)
        dynamic['crash_stack']['extra'] = 1
        self.assertRejected(dynamic, artifacts)

    def test_non_string_crash_stack_keys_raise_prefixed_value_error(self):
        _, dynamic, artifacts = valid_case(40)
        dynamic['crash_stack'][7] = 'not JSON'
        with self.assertRaises(ValueError) as caught:
            validate_record_crash_stack({'dynamic': dynamic}, artifacts)
        self.assertTrue(
            str(caught.exception).startswith('crash_stack provenance: '))

        _, dynamic, artifacts = valid_case(40)
        dynamic['crash_stack']['source_spans'][0][7] = 'not JSON'
        with self.assertRaises(ValueError) as caught:
            validate_record_crash_stack({'dynamic': dynamic}, artifacts)
        self.assertTrue(
            str(caught.exception).startswith('crash_stack provenance: '))

    def test_wrong_types_are_rejected_as_value_error(self):
        for value in (None, [], 'text', 7):
            with self.subTest(crash_stack=value):
                _, dynamic, artifacts = valid_case(40)
                dynamic['crash_stack'] = value
                self.assertRejected(dynamic, artifacts)

        def head_value(index, value):
            return lambda cs: cs['head_frames'].__setitem__(index, value)

        def tail_value(index, value):
            return lambda cs: cs['tail_frames'].__setitem__(index, value)

        def span_value(key, value):
            return lambda cs: cs['source_spans'][0].__setitem__(key, value)

        mutations = {
            'sanitizer number': lambda cs: cs.__setitem__('sanitizer', 7),
            'error_text null': lambda cs: cs.__setitem__('error_text', None),
            'summary_text number': lambda cs: cs.__setitem__(
                'summary_text', 7),
            'head_frames string': lambda cs: cs.__setitem__(
                'head_frames', 'frames'),
            'empty head_frames': lambda cs: cs.__setitem__('head_frames', []),
            'head frame number': head_value(0, 7),
            'tail_frames null': lambda cs: cs.__setitem__(
                'tail_frames', None),
            'tail frame null': tail_value(0, None),
            'total_frames string': lambda cs: cs.__setitem__(
                'total_frames', '40'),
            'total_frames boolean': lambda cs: cs.__setitem__(
                'total_frames', True),
            'total_frames zero': lambda cs: cs.__setitem__(
                'total_frames', 0),
            'omitted_frames string': lambda cs: cs.__setitem__(
                'omitted_frames', '10'),
            'omitted_frames boolean': lambda cs: cs.__setitem__(
                'omitted_frames', True),
            'omitted_frames negative': lambda cs: cs.__setitem__(
                'omitted_frames', -1),
            'source_log_ref number': lambda cs: cs.__setitem__(
                'source_log_ref', 7),
            'empty source_log_ref': lambda cs: cs.__setitem__(
                'source_log_ref', ''),
            'source_spans string': lambda cs: cs.__setitem__(
                'source_spans', 'spans'),
            'span entry string': lambda cs: cs['source_spans'].__setitem__(
                0, 'span'),
            'span missing part': lambda cs: cs['source_spans'][0].pop('part'),
            'span extra key': lambda cs: cs['source_spans'][0].__setitem__(
                'extra', 1),
            'span invalid part': lambda cs: cs['source_spans'][0].__setitem__(
                'part', 'other'),
            'span start_line boolean': span_value('start_line', True),
            'span start_line string': span_value('start_line', '2'),
            'span start_line zero': span_value('start_line', 0),
            'span end_line string': span_value('end_line', '2'),
            'span end_line null': span_value('end_line', None),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                _, dynamic, artifacts = valid_case(40)
                mutate(dynamic['crash_stack'])
                self.assertRejected(dynamic, artifacts)

    def test_log_refs_and_artifacts_must_also_have_usable_shapes(self):
        _, dynamic, artifacts = valid_case(40)
        del dynamic['log_refs']
        self.assertRejected(dynamic, artifacts)

        _, dynamic, artifacts = valid_case(40)
        dynamic['log_refs'] = SOURCE_REF
        self.assertRejected(dynamic, artifacts)

        for artifacts in (None, [], 'artifacts'):
            with self.subTest(artifacts=artifacts):
                _, dynamic, _ = valid_case(40)
                self.assertRejected(dynamic, artifacts)

        for value in (None, 7, 'text'):
            with self.subTest(artifact=value):
                _, dynamic, artifacts = valid_case(40)
                artifacts[SOURCE_REF] = value
                self.assertRejected(dynamic, artifacts)


class NestedObservationTests(CrashStackContractCase):
    def test_nested_observation_without_crash_stack_is_allowed(self):
        _, dynamic, artifacts = valid_case(40)
        dynamic['observations'] = [nested_observation()]
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        self.assertIsNone(validate_document('evidence',
                                            evidence_record(dynamic)))

    def test_deeply_nested_observation_without_crash_stack_is_allowed(self):
        _, dynamic, artifacts = valid_case(40)
        child = nested_observation()
        child['observations'] = [nested_observation()]
        dynamic['observations'] = [child]
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        self.assertIsNone(validate_document('evidence',
                                            evidence_record(dynamic)))

    def test_nested_observation_crash_stack_is_rejected(self):
        _, dynamic, artifacts = valid_case(40)
        dynamic['observations'] = [
            nested_observation(dynamic['crash_stack'])]
        self.assertRejected(dynamic, artifacts)
        with self.assertRaises(ValidationError):
            validate_document('evidence', evidence_record(dynamic))

    def test_nested_crash_stack_is_rejected_without_a_primary_excerpt(self):
        _, dynamic, artifacts = valid_case(40)
        nested = nested_observation(dynamic['crash_stack'])
        del dynamic['crash_stack']
        dynamic['observations'] = [nested]
        self.assertRejected(dynamic, artifacts)
        with self.assertRaises(ValidationError):
            validate_document('evidence', evidence_record(dynamic))

    def test_deeply_nested_observation_crash_stack_is_rejected(self):
        for keep_primary in (True, False):
            with self.subTest(keep_primary=keep_primary):
                _, dynamic, artifacts = valid_case(40)
                child = nested_observation()
                child['observations'] = [
                    nested_observation(dynamic['crash_stack'])]
                dynamic['observations'] = [nested_observation(), child]
                if not keep_primary:
                    del dynamic['crash_stack']
                self.assertRejected(dynamic, artifacts)
                # Deep nested observations are arbitrary extension data to
                # the schema.  The verified archive path still rejects the
                # field through the Python validator.
                self.assertIsNone(validate_document(
                    'evidence', evidence_record(dynamic)))

    def test_unrelated_metadata_crash_stack_keys_are_not_reserved(self):
        _, dynamic, artifacts = valid_case(40)
        del dynamic['crash_stack']
        dynamic['configuration'] = {
            'crash_stack': 'unrelated configuration value'}
        dynamic['extensions'] = {
            'crash_stack': {'note': 'unrelated extension metadata'}}
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        self.assertIsNone(
            validate_document('evidence', evidence_record(dynamic)))

        child = nested_observation()
        child['configuration'] = {'crash_stack': 'control configuration'}
        child['extensions'] = {'crash_stack': ['control metadata']}
        dynamic['observations'] = [child]
        self.assertIsNone(
            validate_record_crash_stack({'dynamic': dynamic}, artifacts))
        self.assertIsNone(
            validate_document('evidence', evidence_record(dynamic)))

    def test_legacy_nested_observations_extra_data_remains_schema_valid(self):
        for value in ({'note': 'legacy metadata'}, 'legacy value', None):
            with self.subTest(value=value):
                _, dynamic, artifacts = valid_case(40)
                del dynamic['crash_stack']
                child = nested_observation()
                child['observations'] = value
                dynamic['observations'] = [child]
                self.assertIsNone(validate_record_crash_stack(
                    {'dynamic': dynamic}, artifacts))
                self.assertIsNone(validate_document(
                    'evidence', evidence_record(dynamic)))


class ArchiveGateTests(unittest.TestCase):
    def test_archive_rejects_a_crash_stack_on_a_nested_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / 'project'
            project.mkdir()
            home = root / 'home'
            home.mkdir()
            env = dict(os.environ)
            env['HOME'] = str(home)

            reply = call(project, 'init', env=env)
            run_dir = Path(reply['data']['run_dir'])
            (project / 'report.json').write_text(
                json.dumps({'issues': [
                    {'description': 'Synthetic review claim.'}]}),
                encoding='utf-8')
            mapping = [{
                'pointer': '/issues/0/description',
                'path': 'src/example.c',
                'start_line': 12,
                'type': 'CWE-787',
                'cwe': ['CWE-787'],
                'severity': 'HIGH',
                'rule_id': 'R-1',
                'version': 'v1',
                'function': 'parse',
            }]
            call(project, 'import', '--format', 'json', '--file',
                 'report.json', '--mapping', json.dumps(mapping), env=env)

            _, dynamic, artifacts = valid_case(40)
            inputs = project / 'evidence-inputs'
            (inputs / 'logs').mkdir(parents=True)
            (inputs / SOURCE_REF).write_bytes(artifacts[SOURCE_REF])
            dynamic['observations'] = [
                nested_observation(dynamic['crash_stack'])]
            (inputs / 'dynamic-EVID-001.json').write_text(
                json.dumps(evidence_record(dynamic), ensure_ascii=False),
                encoding='utf-8')
            rejected = call(
                project, 'evidence', 'FIND-001', '--file',
                'evidence-inputs/dynamic-EVID-001.json', code=2, env=env)
            self.assertEqual(rejected['errors'][0]['code'], 'BAD_ARGUMENTS')
            self.assertFalse((run_dir / 'evidence' / 'EVID-001').exists())

            del dynamic['observations'][0]['crash_stack']
            dynamic['observations'][0]['observations'] = [
                nested_observation(dynamic['crash_stack'])]
            del dynamic['crash_stack']
            (inputs / 'dynamic-EVID-001-deep.json').write_text(
                json.dumps(evidence_record(dynamic), ensure_ascii=False),
                encoding='utf-8')
            rejected = call(
                project, 'evidence', 'FIND-001', '--file',
                'evidence-inputs/dynamic-EVID-001-deep.json', code=2, env=env)
            self.assertEqual(rejected['errors'][0]['code'], 'BAD_ARGUMENTS')
            self.assertFalse((run_dir / 'evidence' / 'EVID-001').exists())

            del dynamic['observations'][0]['observations']
            (inputs / 'dynamic-EVID-001-clean.json').write_text(
                json.dumps(evidence_record(dynamic), ensure_ascii=False),
                encoding='utf-8')
            call(project, 'evidence', 'FIND-001', '--file',
                 'evidence-inputs/dynamic-EVID-001-clean.json', env=env)
            self.assertTrue((run_dir / 'evidence' / 'EVID-001').exists())


if __name__ == '__main__':
    unittest.main()

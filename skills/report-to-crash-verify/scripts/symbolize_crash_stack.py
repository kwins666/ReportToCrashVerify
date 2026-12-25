"""Host-side address-offset symbolization for reviewed crash-stack excerpts.

This helper is intentionally outside ``rtc``: reviewing a raw log, choosing a
debug binary and invoking a host symbolizer is an explicit host action.  The
result is a structured ``crash_stack`` and its pinned symbolization output for
``rtc evidence`` and report display.  Only the frames selected for display
(head 10 + tail 10) are ever passed to the symbolizer.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from crash_stack import HEAD10_TAIL10_LAYOUT, frame_layout

_FRAME_RE = re.compile(r'^\s*#([0-9]+)\s')
_FRAME_ADDRESS_RE = re.compile(
    r'\((.+)\+0x([0-9a-fA-F]+)\)(?:\s+\(BuildId: [^)]*\))?\s*$')
_SANITIZER_FAMILIES = (
    'AddressSanitizer',
    'DataFlowSanitizer',
    'HWAddressSanitizer',
    'MemorySanitizer',
    'ThreadSanitizer',
)
_ERROR_PREFIX_RE = re.compile(
    r'^(?:==[0-9]+==)?(?:ERROR|WARNING): (' + '|'.join(_SANITIZER_FAMILIES)
    + r'): ')
_SUMMARY_PREFIX_RE = re.compile(
    r'^SUMMARY: (' + '|'.join(_SANITIZER_FAMILIES) + r'): ')
_ERROR_TYPE_RE = re.compile(
    r'^(?:==[0-9]+==)?(?:ERROR|WARNING): [^:]+:\s*([^\s]+)')


def _safe_relative_path(path):
    if (not isinstance(path, str) or not path or path.startswith('/')
            or '\\' in path or '\x00' in path
            or any(ord(char) < 32 for char in path)):
        return False
    return all(part not in ('', '.', '..') for part in path.split('/'))


def _parse_frames(source_lines):
    error_index = None
    sanitizer = None
    for index, line in enumerate(source_lines):
        match = _ERROR_PREFIX_RE.match(line)
        if match is not None:
            error_index = index
            sanitizer = match.group(1)
            break
    if error_index is None:
        raise ValueError('sanitizer ERROR/WARNING line was not found')
    summary_index = None
    for index in range(error_index + 1, len(source_lines)):
        match = _SUMMARY_PREFIX_RE.match(source_lines[index])
        if match is not None and match.group(1) == sanitizer:
            summary_index = index
            break
    if summary_index is None:
        raise ValueError('matching sanitizer SUMMARY line was not found')
    frame_lines = {}
    collecting = False
    primary_done = False
    for index in range(error_index + 1, summary_index):
        match = _FRAME_RE.match(source_lines[index])
        if match is None:
            if collecting:
                primary_done = True
            continue
        if primary_done:
            # ASan may append allocation/free stacks after the primary crash
            # stack. They start again at #0 and are not this crash's frames.
            continue
        collecting = True
        number = int(match.group(1))
        if number in frame_lines:
            raise ValueError(f'duplicate stack frame #{number}')
        frame_lines[number] = (index, source_lines[index])
    total = len(frame_lines)
    if total == 0 or sorted(frame_lines) != list(range(total)):
        raise ValueError('stack frames must be consecutive from #0')
    return (error_index, sanitizer, summary_index,
            [frame_lines[number] for number in range(total)])


def _addr2line_version(addr2line):
    try:
        completed = subprocess.run(
            [str(addr2line), '--version'], capture_output=True, text=True,
            timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError('symbolizer could not be started') from exc
    text = (completed.stdout or completed.stderr or '').strip()
    if completed.returncode != 0 or not text:
        raise ValueError('symbolizer version could not be read')
    return text.splitlines()[0].strip()


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _parse_source_location(text, source_prefix):
    """Return a safe relative path for a symbolizer file text, or None."""
    file_text = text.strip()
    if not file_text or file_text == '??':
        return None
    # GNU addr2line may append a discriminator suffix after the line.
    file_text = re.sub(r'\s+\(discriminator\s+\d+\)\s*$', '', file_text)
    prefix = source_prefix
    if not prefix.endswith('/'):
        prefix += '/'
    if not file_text.startswith(prefix):
        return None
    relative = file_text[len(prefix):]
    if not _safe_relative_path(relative):
        return None
    return relative


def _parse_line(text):
    cleaned = re.sub(
        r'\s+\(discriminator\s+\d+\)\s*$', '', text.strip())
    match = re.match(r'^(.*):([0-9]+)\s*$', cleaned)
    if match is None:
        return None, None
    return match.group(1), int(match.group(2))


def build_crash_stack(log_text, *, module, binary, addr2line,
                      source_prefix, source_log_ref, symbolization_ref,
                      error_type=None):
    """Return a new sampled crash_stack, symbolizing only displayed frames.

    ``module`` is the module name exactly as it appears inside ASan frames
    (for example ``/binaries/jq-asan``); ``binary`` is the matching ELF file
    with debug information.  Other modules are intentionally left unresolved.
    """
    if not isinstance(log_text, str):
        raise ValueError('log_text must be a string')
    if not isinstance(module, str) or not module:
        raise ValueError('module must be a nonempty string')
    if not isinstance(source_prefix, str) or not source_prefix:
        raise ValueError('source_prefix must be a nonempty string')
    if not _safe_relative_path(source_log_ref):
        raise ValueError('source_log_ref must be a safe relative path')
    if not _safe_relative_path(symbolization_ref):
        raise ValueError('symbolization_ref must be a safe relative path')
    binary_path = Path(binary)
    if not binary_path.is_file():
        raise ValueError('debug binary was not found')
    addr2line_path = str(addr2line)

    source_lines = log_text.splitlines()
    (error_index, sanitizer, summary_index,
     frame_info) = _parse_frames(source_lines)
    total = len(frame_info)
    shown_head, shown_tail, omitted = frame_layout(
        total, layout=HEAD10_TAIL10_LAYOUT)
    head_count = shown_head
    tail_start = total - shown_tail
    selected = list(range(head_count))
    if shown_tail:
        selected.extend(range(tail_start, total))
    frames_by_number = {
        number: frame for number, (_, frame) in enumerate(frame_info)}

    error_text = source_lines[error_index]
    summary_text = source_lines[summary_index]
    if error_type is None:
        match = _ERROR_TYPE_RE.match(error_text)
        error_type = match.group(1) if match is not None else None
    if not isinstance(error_type, str) or not error_type.strip():
        raise ValueError('error_type could not be determined from the log')
    error_type = error_type.strip()
    if error_type not in error_text and error_type not in summary_text:
        raise ValueError('error_type does not occur in the diagnostic')

    # Only selected target-module frames become symbolizer inputs.  Frames
    # outside the head 10/tail 10 and system-library frames are never sent.
    targets = []
    for number in selected:
        frame = frames_by_number[number]
        match = _FRAME_ADDRESS_RE.search(frame)
        if match is None or match.group(1) != module:
            continue
        targets.append((number, int(match.group(2), 16),
                        '0x' + match.group(2).lower()))
    if not targets:
        raise ValueError('no visible target frame has a module and offset')

    version = _addr2line_version(addr2line_path)
    try:
        completed = subprocess.run(
            [addr2line_path, '-f', '-C', '-e', str(binary_path),
             *['0x{:x}'.format(offset) for _, offset, _ in targets]],
            capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError('symbolizer could not be started') from exc
    if completed.returncode != 0:
        raise ValueError('symbolizer failed')
    output_lines = completed.stdout.splitlines()
    if len(output_lines) != 2 * len(targets):
        raise ValueError('symbolizer output did not match requested frames')

    annotations = []
    for position, (number, _offset, offset_text) in enumerate(targets):
        function = output_lines[position * 2].strip()
        location = output_lines[position * 2 + 1].strip()
        file_text, line = _parse_line(location)
        if not function or function == '??' or file_text is None:
            continue
        path = _parse_source_location(file_text, source_prefix)
        if path is None or line is None or line < 1:
            continue
        annotations.append({
            'frame_number': number,
            'module': module,
            'offset': offset_text,
            'function': function,
            'path': path,
            'line': line,
        })
    if not annotations:
        raise ValueError('no visible target frame could be symbolized')

    spans = [
        {'part': 'error', 'start_line': error_index + 1,
         'end_line': error_index + 1},
    ]
    head_first = frame_info[0][0] + 1
    head_last = frame_info[head_count - 1][0] + 1
    spans.append({'part': 'head', 'start_line': head_first,
                  'end_line': head_last})
    if shown_tail:
        tail_first = frame_info[tail_start][0] + 1
        tail_last = frame_info[total - 1][0] + 1
        spans.append({'part': 'tail', 'start_line': tail_first,
                      'end_line': tail_last})
    spans.append({'part': 'summary', 'start_line': summary_index + 1,
                  'end_line': summary_index + 1})

    metadata = {
        'tool': Path(addr2line_path).name,
        'tool_version': version,
        'binary_sha256': _sha256_file(binary_path),
        'source_prefix': source_prefix,
        'output_ref': symbolization_ref,
    }
    crash_stack = {
        'layout': HEAD10_TAIL10_LAYOUT,
        'sanitizer': sanitizer,
        'error_type': error_type,
        'error_text': error_text,
        'summary_text': summary_text,
        'head_frames': [frames_by_number[number]
                        for number in range(head_count)],
        'tail_frames': ([frames_by_number[number]
                         for number in range(tail_start, total)]
                        if shown_tail else []),
        'total_frames': total,
        'omitted_frames': omitted,
        'source_log_ref': source_log_ref,
        'source_spans': spans,
        'source_annotations': annotations,
        'symbolization': metadata,
    }
    # Keep disjoint from runtime data: caller writes the symbolization
    # artifact only after this validated shape is produced.
    return crash_stack


def _write_outputs(crash_stack, symbolization_out, crash_stack_out):
    artifact = {
        'tool': crash_stack['symbolization']['tool'],
        'tool_version': crash_stack['symbolization']['tool_version'],
        'binary_sha256': crash_stack['symbolization']['binary_sha256'],
        'source_prefix': crash_stack['symbolization']['source_prefix'],
        'frames': crash_stack['source_annotations'],
    }
    for path, payload in (
            (symbolization_out, artifact), (crash_stack_out, crash_stack)):
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + '\n',
            encoding='utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Build a head10-tail10 crash_stack with symbolized '
                    'address offsets from a sanitizer log.')
    parser.add_argument('--log', required=True)
    parser.add_argument('--module', required=True)
    parser.add_argument('--binary', required=True)
    parser.add_argument('--addr2line', default='addr2line')
    parser.add_argument('--source-prefix', required=True)
    parser.add_argument('--source-log-ref', required=True)
    parser.add_argument('--symbolization-ref', required=True)
    parser.add_argument('--symbolization-out', required=True)
    parser.add_argument('--crash-stack-out', required=True)
    parser.add_argument('--error-type')
    args = parser.parse_args(argv)
    try:
        log_text = Path(args.log).read_text(encoding='utf-8')
        crash_stack = build_crash_stack(
            log_text, module=args.module, binary=args.binary,
            addr2line=args.addr2line, source_prefix=args.source_prefix,
            source_log_ref=args.source_log_ref,
            symbolization_ref=args.symbolization_ref,
            error_type=args.error_type)
        _write_outputs(
            crash_stack, args.symbolization_out, args.crash_stack_out)
    except (OSError, ValueError) as exc:
        print(f'symbolize_crash_stack: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

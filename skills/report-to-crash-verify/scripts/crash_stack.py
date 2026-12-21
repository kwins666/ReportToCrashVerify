"""Pure semantics and formatting for reviewed sanitizer crash-stack excerpts."""

import re
from collections.abc import Mapping

MAX_HEAD_FRAMES = 20
MAX_TAIL_FRAMES = 10
MAX_EXCERPT_BYTES = 16 * 1024

_CRASH_STACK_KEYS = frozenset((
    'sanitizer', 'error_text', 'summary_text', 'head_frames',
    'tail_frames', 'total_frames', 'omitted_frames', 'source_log_ref',
    'source_spans',
))
_SPAN_KEYS = frozenset(('part', 'start_line', 'end_line'))
_FRAME_RE = re.compile(r'^\s*#([0-9]+)\s')
_LINE_BOUNDARIES = frozenset('\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029')
_SANITIZER_FAMILIES = frozenset((
    'AddressSanitizer',
    'DataFlowSanitizer',
    'HWAddressSanitizer',
    'MemorySanitizer',
    'ThreadSanitizer',
))
_SANITIZER_ERROR_PATTERNS = {
    name: re.compile(
        r'^(?:==[0-9]+==)?(?:ERROR|WARNING): ' + re.escape(name) + r':')
    for name in _SANITIZER_FAMILIES
}
_SANITIZER_SUMMARY_PATTERNS = {
    name: re.compile(r'^SUMMARY: ' + re.escape(name) + r':')
    for name in _SANITIZER_FAMILIES
}


def _error(message):
    return ValueError('crash_stack provenance: ' + message)


def _is_integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _require_text(name, value):
    if not isinstance(value, str) or not value:
        raise _error(f'{name} must be a nonempty string')
    if any(character in _LINE_BOUNDARIES for character in value):
        raise _error(f'{name} must be a single source line')
    return value


def _location(path):
    return 'dynamic' + ''.join(
        f'[{part}]' if isinstance(part, int) else f'.{part}'
        for part in path)


def _reject_nested_crash_stacks(dynamic):
    """Reject crash_stack only on nested control-observation entries."""
    pending = [((), dynamic)]
    seen = set()
    while pending:
        path, observation = pending.pop()
        if id(observation) in seen or not isinstance(observation, Mapping):
            continue
        seen.add(id(observation))
        children = observation.get('observations')
        if not isinstance(children, (list, tuple)):
            continue
        for index, child in enumerate(children):
            child_path = (*path, 'observations', index)
            if not isinstance(child, Mapping):
                continue
            if 'crash_stack' in child:
                raise _error(
                    _location(child_path) + ' must not carry crash_stack')
            pending.append((child_path, child))


def frame_layout(total_frames):
    """Return (shown_head, shown_tail, omitted)."""
    if not _is_integer(total_frames) or total_frames < 1:
        raise ValueError('total_frames must be a positive integer')
    if total_frames <= MAX_HEAD_FRAMES:
        return total_frames, 0, 0
    if total_frames <= MAX_HEAD_FRAMES + MAX_TAIL_FRAMES:
        return MAX_HEAD_FRAMES, total_frames - MAX_HEAD_FRAMES, 0
    return (MAX_HEAD_FRAMES, MAX_TAIL_FRAMES,
            total_frames - MAX_HEAD_FRAMES - MAX_TAIL_FRAMES)


def validate_record_crash_stack(record, artifacts):
    """Raise ValueError unless the optional excerpt matches its source log."""
    if not isinstance(record, Mapping):
        raise _error('evidence record must be an object')
    dynamic = record.get('dynamic')
    if not isinstance(dynamic, Mapping):
        return None
    # Only the primary dynamic observation may carry a crash stack; nested
    # observations are control runs, at any depth.
    _reject_nested_crash_stacks(dynamic)
    if 'crash_stack' not in dynamic:
        return None
    if dynamic.get('dynamic_verdict') != 'REPRODUCED':
        raise _error('dynamic_verdict must be REPRODUCED')
    if dynamic.get('related') is not True:
        raise _error('related must be true')

    crash_stack = dynamic['crash_stack']
    if not isinstance(crash_stack, Mapping):
        raise _error('crash_stack must be an object')
    if any(not isinstance(key, str) for key in crash_stack):
        raise _error('crash_stack keys must be strings')
    missing = sorted(_CRASH_STACK_KEYS - set(crash_stack))
    if missing:
        raise _error('crash_stack is missing ' + ', '.join(missing))
    extra = sorted(set(crash_stack) - _CRASH_STACK_KEYS)
    if extra:
        raise _error('crash_stack has unexpected keys ' + ', '.join(extra))

    sanitizer = crash_stack['sanitizer']
    if not isinstance(sanitizer, str) or not sanitizer.strip():
        raise _error('sanitizer must be a nonempty string')
    if sanitizer not in _SANITIZER_ERROR_PATTERNS:
        raise _error('sanitizer must name a supported sanitizer family')
    error_text = _require_text('error_text', crash_stack['error_text'])
    summary_text = _require_text('summary_text', crash_stack['summary_text'])

    head_frames = crash_stack['head_frames']
    if not isinstance(head_frames, list):
        raise _error('head_frames must be an array')
    if not head_frames:
        raise _error('head_frames must contain at least one frame')
    if len(head_frames) > MAX_HEAD_FRAMES:
        raise _error(
            f'head_frames must contain at most {MAX_HEAD_FRAMES} frames')
    for index, frame in enumerate(head_frames):
        _require_text(f'head_frames[{index}]', frame)

    tail_frames = crash_stack['tail_frames']
    if not isinstance(tail_frames, list):
        raise _error('tail_frames must be an array')
    if len(tail_frames) > MAX_TAIL_FRAMES:
        raise _error(
            f'tail_frames must contain at most {MAX_TAIL_FRAMES} frames')
    for index, frame in enumerate(tail_frames):
        _require_text(f'tail_frames[{index}]', frame)

    total_frames = crash_stack['total_frames']
    if not _is_integer(total_frames) or total_frames < 1:
        raise _error('total_frames must be a positive integer')
    omitted_frames = crash_stack['omitted_frames']
    if not _is_integer(omitted_frames) or omitted_frames < 0:
        raise _error('omitted_frames must be a nonnegative integer')

    source_log_ref = crash_stack['source_log_ref']
    if not isinstance(source_log_ref, str) or not source_log_ref:
        raise _error('source_log_ref must be a nonempty string')
    log_refs = dynamic.get('log_refs')
    if not isinstance(log_refs, list) or source_log_ref not in log_refs:
        raise _error('source_log_ref must be listed in dynamic.log_refs')

    if not isinstance(artifacts, Mapping):
        raise _error('artifacts must be a ref-to-bytes mapping')
    if source_log_ref not in artifacts:
        raise _error(
            f'source log artifact {source_log_ref!r} is not present')
    data = artifacts[source_log_ref]
    if not isinstance(data, (bytes, bytearray)):
        raise _error('source log artifact must be bytes')
    try:
        source_text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise _error('source log artifact is not valid UTF-8') from None
    source_lines = source_text.splitlines()

    source_spans = crash_stack['source_spans']
    if not isinstance(source_spans, list):
        raise _error('source_spans must be an array')
    expected_parts = ['error', 'head']
    if tail_frames:
        expected_parts.append('tail')
    expected_parts.append('summary')
    if len(source_spans) != len(expected_parts):
        raise _error(
            'source_spans must list ' + ', '.join(expected_parts)
            + ' in that order')
    ranges = {}
    previous_end = 0
    for position, (span, expected_part) in enumerate(
            zip(source_spans, expected_parts)):
        if not isinstance(span, Mapping):
            raise _error('source_spans entries must be objects')
        if any(not isinstance(key, str) for key in span):
            raise _error('source_spans entries must have string keys')
        if set(span) != _SPAN_KEYS:
            raise _error(
                'each source_spans entry must contain exactly part, '
                'start_line and end_line')
        part = span['part']
        if part != expected_part:
            raise _error(
                f'source_spans[{position}] must be {expected_part!r}')
        if part in ranges:
            raise _error(f'duplicate source span role {part!r}')
        start = span['start_line']
        end = span['end_line']
        if not _is_integer(start) or start < 1:
            raise _error(f'{part} span start_line must be a positive integer')
        if not _is_integer(end):
            raise _error(f'{part} span end_line must be an integer')
        if start > end:
            raise _error(f'{part} span is reversed')
        if start <= previous_end:
            raise _error(
                f'{part} span overlaps or precedes the previous span')
        if end > len(source_lines):
            raise _error(f'{part} span is outside the source log')
        previous_end = end
        ranges[part] = (start, end)

    def cited_lines(part):
        start, end = ranges[part]
        return source_lines[start - 1:end]

    error_lines = cited_lines('error')
    if len(error_lines) != 1 or error_text != error_lines[0]:
        raise _error('error_text does not match its cited source line')
    cited_head = cited_lines('head')
    if len(cited_head) != len(head_frames):
        raise _error(
            'head span does not cover exactly the cited head frames')
    for index, (frame, line) in enumerate(zip(head_frames, cited_head)):
        if frame != line:
            raise _error(
                f'head frame {index} does not match its cited source line')
    if tail_frames:
        cited_tail = cited_lines('tail')
        if len(cited_tail) != len(tail_frames):
            raise _error(
                'tail span does not cover exactly the cited tail frames')
        for index, (frame, line) in enumerate(zip(tail_frames, cited_tail)):
            if frame != line:
                raise _error(
                    f'tail frame {index} does not match its cited source line')
    summary_lines = cited_lines('summary')
    if len(summary_lines) != 1 or summary_text != summary_lines[0]:
        raise _error('summary_text does not match its cited source line')

    shown_head, shown_tail, omitted = frame_layout(total_frames)
    if len(head_frames) != shown_head:
        raise _error(
            f'total_frames {total_frames} requires {shown_head} head frames')
    if len(tail_frames) != shown_tail:
        raise _error(
            f'total_frames {total_frames} requires {shown_tail} tail frames')
    if omitted_frames != omitted:
        raise _error(
            f'total_frames {total_frames} requires {omitted} omitted frames')
    if total_frames != len(head_frames) + len(tail_frames) + omitted_frames:
        raise _error('total_frames does not equal the cited frame counts')

    if _SANITIZER_ERROR_PATTERNS[sanitizer].match(error_text) is None:
        raise _error(
            'error_text must start with the sanitizer ERROR or WARNING '
            'diagnostic')
    if _SANITIZER_SUMMARY_PATTERNS[sanitizer].match(summary_text) is None:
        raise _error(
            'summary_text must begin with SUMMARY: and name the sanitizer')

    for index, frame in enumerate(head_frames):
        match = _FRAME_RE.match(frame)
        if match is None:
            raise _error(
                f'head_frames[{index}] is not a numbered frame line')
        if match.group(1) != str(index):
            raise _error(f'head_frames[{index}] must be numbered #{index}')
    tail_first_number = total_frames - len(tail_frames)
    for index, frame in enumerate(tail_frames):
        match = _FRAME_RE.match(frame)
        if match is None:
            raise _error(
                f'tail_frames[{index}] is not a numbered frame line')
        expected_number = tail_first_number + index
        if match.group(1) != str(expected_number):
            raise _error(
                f'tail_frames[{index}] must be numbered #{expected_number}')

    if tail_frames:
        head_end_line = ranges['head'][1]
        tail_start_line = ranges['tail'][0]
        if omitted_frames:
            gap = source_lines[head_end_line:tail_start_line - 1]
            if len(gap) != omitted_frames:
                raise _error(
                    'omitted_frames does not match the source lines between '
                    'the head and tail spans')
            for offset, line in enumerate(gap):
                match = _FRAME_RE.match(line)
                expected_number = len(head_frames) + offset
                if (match is None
                        or match.group(1) != str(expected_number)):
                    raise _error(
                        'lines between the head and tail spans are not the '
                        'omitted consecutive frame lines')
        elif tail_start_line != head_end_line + 1:
            raise _error(
                'head and tail spans must be adjacent when no frames are '
                'omitted')

    # Reject any uncited frame line before the head or after the tail, too.
    expected_frames = list(head_frames)
    if tail_frames and omitted_frames:
        expected_frames.extend(
            source_lines[ranges['head'][1]:ranges['tail'][0] - 1])
    expected_frames.extend(tail_frames)
    between = source_lines[ranges['error'][1]:ranges['summary'][0] - 1]
    encountered = [line for line in between if _FRAME_RE.match(line)]
    if encountered != expected_frames:
        raise _error(
            'frames between the ERROR and SUMMARY spans must be exactly the '
            'cited head and tail frames')

    selected_bytes = sum(
        len(text.encode('utf-8'))
        for text in (error_text, *head_frames, *tail_frames, summary_text))
    if selected_bytes > MAX_EXCERPT_BYTES:
        raise _error(
            f'selected text is {selected_bytes} UTF-8 bytes; the limit is '
            f'{MAX_EXCERPT_BYTES}')
    return None


def format_excerpt(value, *, omitted_label='... {count} frames omitted ...'):
    """Join ERROR, head, optional localized marker, tail and SUMMARY."""
    lines = [value['error_text'], *value['head_frames']]
    omitted = value.get('omitted_frames', 0)
    if omitted:
        lines.append(omitted_label.format(count=omitted))
    lines.extend(value['tail_frames'])
    lines.append(value['summary_text'])
    return '\n'.join(lines)

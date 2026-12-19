"""Process-level tests for ``rtc import``, ``rtc list`` and ``rtc show``."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import state
from cli_support import ENTRY, SCRIPTS, call, call_script, reply_from


SHA256 = __import__('re').compile(r'^[0-9a-f]{64}$')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sarif_rule(rule_id='R1', cwe='CWE-787'):
    tags = []
    if cwe:
        tags.append('external/cwe/' + cwe.lower())
    return {'id': rule_id, 'properties': {'tags': tags}}


def sarif_result(text='claim', *, rule_id='R1', rule_index=0, path='src/a.c',
                 line=10, column=2, message=True):
    value = {
        'ruleId': rule_id,
        'ruleIndex': rule_index,
        'level': 'error',
        'message': {'text': text} if message else {},
        'locations': [{
            'physicalLocation': {
                'artifactLocation': {'uri': path},
                'region': {'startLine': line, 'startColumn': column},
            },
        }],
    }
    return value


def sarif_document(results, rules=None):
    rules = [sarif_rule()] if rules is None else rules
    return {
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {'name': 'synthetic', 'version': '1',
                                'rules': rules}},
            'results': results,
        }],
    }


def flat_context(*, path='src/a.c', line=10, version='rev-1',
                 rule_id='R-1', type_value='CWE-787', cwe=('CWE-787',)):
    return {
        'type': type_value,
        'cwe': list(cwe),
        'severity': 'HIGH',
        'rule_id': rule_id,
        'path': path,
        'start_line': line,
        'function': 'parse',
        'version': version,
    }


class CliImportTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.env = dict(os.environ)
        self.env['HOME'] = str(self.home)
        self.maxDiff = None

    # -- process and filesystem helpers ---------------------------------
    def call(self, *args, root=None, code=0, stdin=None):
        return call(self.project if root is None else root, *args,
                    stdin=stdin, code=code, env=self.env)

    def call_script(self, script, *args, code=0, stdin=None):
        return call_script(self.project, script, *args, stdin=stdin,
                           code=code, env=self.env)

    def call_bytes(self, *args, stdin=b'', code=0):
        process = subprocess.run(
            [sys.executable, str(ENTRY), *args],
            cwd=self.project, input=stdin, capture_output=True, timeout=30,
            env=self.env)
        return reply_from(process, code)

    @property
    def workspace(self):
        return self.project / '.report-to-crash-verify'

    def write_text(self, relative, text):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def write_bytes(self, relative, data):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def read_json(self, path):
        return json.loads(Path(path).read_text('utf-8'))

    def init(self):
        reply = self.call('init')
        return reply, Path(reply['data']['run_dir'])

    def import_json(self, texts, *, run_id=None, context=None):
        doc = {'issues': [{'description': text} for text in texts]}
        mapping = []
        for index, _text in enumerate(texts):
            entry = {'pointer': f'/issues/{index}/description'}
            if context is None:
                entry.update(flat_context(
                    path=f'src/f{index}.c', line=index + 1))
            else:
                entry.update(context(index))
            mapping.append(entry)
        self.write_text('json-report.json', json.dumps(doc, ensure_ascii=False))
        args = ['import', '--format', 'json', '--file', 'json-report.json',
                '--mapping', json.dumps(mapping, ensure_ascii=False)]
        if run_id is not None:
            args += ['--run', run_id]
        return self.call(*args)

    @staticmethod
    def tree_snapshot(root):
        snapshot = {}
        root = Path(root)
        for path in sorted(root.rglob('*')):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[relative] = ('link', os.readlink(path))
            elif path.is_dir():
                snapshot[relative] = ('dir',)
            elif path.is_file():
                snapshot[relative] = (
                    'file',
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    path.stat().st_mtime_ns,
                )
            else:
                snapshot[relative] = ('other',)
        return snapshot

    def failure_script(self, target, *, after=False):
        body = [
            'import sys',
            f'sys.path.insert(0, {str(SCRIPTS)!r})',
            'import rtc',
            'import state',
            '_real_save = state.save',
            'def _failing_save(path, value):',
            '    if str(path).replace("\\\\", "/").endswith('
            f'{("/" + target)!r}):',
        ]
        if after:
            body += [
                '        _real_save(path, value)',
                '        raise OSError("injected write failure")',
                '    return _real_save(path, value)',
            ]
        else:
            body += [
                '        raise OSError("injected write failure")',
                '    return _real_save(path, value)',
            ]
        body += [
            'state.save = _failing_save',
            'raise SystemExit(rtc.main(sys.argv[1:]))',
        ]
        script = self.root / ('flaky-after.py' if after else 'flaky.py')
        script.write_text('\n'.join(body) + '\n', encoding='utf-8')
        return script


class ImportBasicsTests(CliImportTestCase):
    def test_empty_sarif_from_stdin_is_valid_and_writes_import_artifacts(self):
        init, run_dir = self.init()
        raw = '{"runs":[]}'
        out = self.call('import', '--format', 'sarif', '--stdin', stdin=raw)
        self.assertEqual(out['run_id'], init['run_id'])
        self.assertEqual(out['data']['total'], 0)
        self.assertEqual(out['data']['counts']['findings'], 0)
        self.assertEqual(out['data']['counts']['unresolved'], 0)
        self.assertEqual(out['data']['counts']['duplicates'], 0)
        self.assertEqual(self.call('list')['data']['items'], [])
        self.assertEqual(self.call('list')['data']['total'], 0)
        self.assertEqual(self.call('status')['data']['counts']['findings'], 0)

        snapshot = run_dir / 'input' / 'report.sarif.json'
        self.assertEqual(snapshot.read_bytes(), raw.encode('utf-8'))
        record = self.read_json(run_dir / 'import.json')
        self.assertEqual(record['format'], 'sarif')
        self.assertEqual(record['input']['ref'], 'input/report.sarif.json')
        self.assertEqual(record['input']['size'], len(raw.encode('utf-8')))
        self.assertRegex(record['input']['sha256'], SHA256)
        self.assertEqual(record['input']['sha256'],
                         sha256_hex(raw.encode('utf-8')))
        self.assertEqual(record['input']['source'], {'kind': 'stdin'})
        self.assertIsNone(record['mapping'])
        self.assertEqual(record['counts']['findings'], 0)
        self.assertEqual(record['findings'], [])
        self.assertTrue((run_dir / 'import_result.json').is_file())
        self.assertEqual(list((run_dir / 'findings').iterdir()), [])
        self.assertEqual(self.read_json(run_dir / 'state.json')['findings'], {})

    def test_file_sarif_keeps_multiple_findings_and_unresolved_diagnostics(self):
        _init, run_dir = self.init()
        doc = sarif_document([
            sarif_result('first message', path='src/a.c', line=10),
            sarif_result(rule_id='R1', line=12, message=False),
            sarif_result('  second message\nwith newline  ', path='src/b.c',
                         line=20),
        ])
        raw = json.dumps(doc, ensure_ascii=False, indent=1).encode('utf-8')
        path = self.write_bytes('reports/finding.sarif', raw)
        out = self.call('import', '--format', 'sarif', '--file',
                        str(path.relative_to(self.project)))
        self.assertEqual(out['data']['total'], 2)
        self.assertEqual(out['data']['counts']['unresolved'], 1)
        self.assertEqual(out['data']['counts']['duplicates'], 0)
        self.assertEqual((run_dir / 'input' / 'report.sarif.json').read_bytes(),
                         raw)
        record = self.read_json(run_dir / 'import.json')
        self.assertEqual(record['input']['source']['kind'], 'file')
        self.assertEqual(record['input']['source']['path'], str(path.resolve()))
        self.assertEqual(sha256_hex(raw), record['input']['sha256'])

        findings_dir = run_dir / 'findings'
        first = self.read_json(findings_dir / 'FIND-001' / 'finding.json')
        second = self.read_json(findings_dir / 'FIND-002' / 'finding.json')
        self.assertEqual(first['id'], 'FIND-001')
        self.assertEqual(first['source'], 'SARIF')
        self.assertEqual(first['source_ref'], '/runs/0/results/0')
        self.assertEqual(first['original_text'], 'first message')
        self.assertEqual(first['readiness'], 'PARTIAL')  # no source version
        self.assertIn('identity', first)
        self.assertEqual(second['source_ref'], '/runs/0/results/2')
        self.assertEqual(second['original_text'],
                         '  second message\nwith newline  ')
        self.assertEqual(second['text'], second['original_text'])
        self.assertIn('version', second['missing_fields'])

        diagnostics = self.read_json(run_dir / 'import_result.json')
        self.assertEqual(diagnostics['counts'],
                         record['counts'])
        self.assertEqual(len(diagnostics['unresolved']), 1)
        missing = diagnostics['unresolved'][0]
        self.assertEqual(missing['reason'], 'MISSING_MESSAGE')
        self.assertEqual(missing['source_ref'], '/runs/0/results/1')
        self.assertIsNone(missing['text'])
        self.assertEqual(record['unresolved']['count'], 1)
        self.assertEqual(record['unresolved']['sha256'],
                         sha256_hex((run_dir / 'import_result.json').read_bytes()))

        listing = self.call('list')
        self.assertEqual(listing['data']['total'], 2)
        self.assertEqual([item['id'] for item in listing['data']['items']],
                         ['FIND-001', 'FIND-002'])
        item = listing['data']['items'][0]
        self.assertEqual(item['source_ref'], '/runs/0/results/0')
        self.assertIsNone(item['type'])
        self.assertEqual(item['cwe'], ['CWE-787'])
        self.assertEqual(item['readiness'], 'PARTIAL')
        self.assertEqual(item['duplicate_of'], None)
        self.assertEqual(item['locations'][0]['path'], 'src/a.c')
        self.assertEqual(item['locations'][0]['start_line'], 10)
        self.assertNotIn('original_text', item)

        status = self.call('status')['data']
        self.assertEqual(status['counts']['findings'], 2)
        self.assertEqual(status['counts']['by_stage']['static']['PENDING'], 2)
        self.assertEqual(status['counts']['by_finding']['FIND-002']['status'],
                         'PENDING')

    def test_json_pointer_mapping_accepts_flat_and_nested_context(self):
        _init, run_dir = self.init()
        doc = {
            'issues': [
                {'description': '  first issue text  '},
                {'description': 'second issue text'},
                {'other': 'not selected'},
            ],
        }
        flat = flat_context(path='src/a.c', line=12)
        nested = {
            'version': 'rev-9',
            'classification': {'type': 'CWE-79', 'cwe': ['CWE-79'],
                               'severity': 'LOW', 'rule_id': 'R-9'},
            'locations': [{'path': 'src/b.c', 'start_line': 4,
                           'start_column': 1, 'function': 'render'}],
            'title': 'Nested title',
            'origin': 'REPORT',
        }
        mapping = [
            {'pointer': '/issues/0/description', **flat},
            {'pointer': '/issues/1/description', 'context': nested},
        ]
        self.write_text('report.json', json.dumps(doc, ensure_ascii=False))
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', json.dumps(mapping, ensure_ascii=False))
        self.assertEqual(out['data']['total'], 2)
        self.assertEqual(out['data']['counts']['unresolved'], 0)
        self.assertEqual(
            (run_dir / 'input' / 'report.json').read_bytes(),
            json.dumps(doc, ensure_ascii=False).encode('utf-8'))
        first = self.read_json(run_dir / 'findings' / 'FIND-001' / 'finding.json')
        second = self.read_json(run_dir / 'findings' / 'FIND-002' / 'finding.json')
        self.assertEqual(first['source'], 'JSON')
        self.assertEqual(first['source_ref'], '/issues/0/description')
        self.assertEqual(first['original_text'], '  first issue text  ')
        self.assertEqual(first['text'], first['original_text'])
        self.assertEqual(first['readiness'], 'READY')
        self.assertEqual(first['classification']['type'], 'CWE-787')
        self.assertEqual(first['classification']['cwe'], ['CWE-787'])
        self.assertEqual(first['classification']['severity'], 'HIGH')
        self.assertEqual(first['classification']['rule_id'], 'R-1')
        self.assertEqual(first['locations'][0]['path'], 'src/a.c')
        self.assertEqual(first['locations'][0]['start_line'], 12)
        self.assertEqual(first['version'], 'rev-1')
        self.assertIn('identity', first)
        self.assertEqual(second['readiness'], 'READY')
        self.assertEqual(second['classification']['type'], 'CWE-79')
        self.assertEqual(second['classification']['rule_id'], 'R-9')
        self.assertEqual(second['locations'][0]['path'], 'src/b.c')
        self.assertEqual(second['title'], 'Nested title')
        self.assertEqual(second['version'], 'rev-9')

        record = self.read_json(run_dir / 'import.json')
        mapping_path = run_dir / 'input' / 'mapping.json'
        self.assertEqual(record['mapping']['ref'], 'input/mapping.json')
        self.assertEqual(record['mapping']['size'], mapping_path.stat().st_size)
        self.assertEqual(record['mapping']['sha256'],
                         sha256_hex(mapping_path.read_bytes()))
        self.assertEqual(json.loads(mapping_path.read_text('utf-8')), mapping)
        self.assertEqual([item['id'] for item in record['findings']],
                         ['FIND-001', 'FIND-002'])
        for item in record['findings']:
            self.assertEqual(
                item['sha256'],
                sha256_hex((run_dir / item['ref']).read_bytes()))

    def test_json_mapping_unresolved_pointer_is_saved_not_fabricated(self):
        _init, run_dir = self.init()
        self.write_text('report.json', json.dumps({'a': 'A', 'n': 1}))
        mapping = [
            {'pointer': '/missing', **flat_context()},
            {'pointer': '/n', **flat_context()},
            {'pointer': '/a', **flat_context()},
        ]
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', json.dumps(mapping))
        self.assertEqual(out['data']['total'], 1)
        self.assertEqual(out['data']['counts']['unresolved'], 2)
        diagnostics = self.read_json(run_dir / 'import_result.json')
        self.assertEqual([item['reason'] for item in diagnostics['unresolved']],
                         ['POINTER_NOT_FOUND', 'POINTER_NOT_TEXT'])
        self.assertEqual(self.call('list')['data']['total'], 1)
        self.assertEqual(
            self.call('list')['data']['items'][0]['source_ref'], '/a')

    def test_markdown_ranges_use_decoded_unicode_character_offsets(self):
        _init, run_dir = self.init()
        text = ('# 崩溃报告\n\n'
                '漏洞说明：解析器在 😀 输入上发生越界写入。\n'
                'Second claim: use-after-free in cleanup.\n')
        first = '漏洞说明：解析器在 😀 输入上发生越界写入。'
        second = 'Second claim: use-after-free in cleanup.'
        start1 = text.index(first)
        end1 = start1 + len(first)
        start2 = text.index(second)
        end2 = start2 + len(second)
        self.assertNotEqual(len(first), len(first.encode('utf-8')))
        raw = text.encode('utf-8')
        self.write_bytes('report.md', raw)
        mapping = [
            {'start': start1, 'end': end1, 'text': first,
             **flat_context(path='src/a.c', line=10)},
            {'start': start2, 'end': end2, 'original_text': second,
             'context': flat_context(path='src/b.c', line=30)},
        ]
        out = self.call('import', '--format', 'markdown', '--file',
                        'report.md', '--mapping', json.dumps(mapping,
                                                           ensure_ascii=False))
        self.assertEqual(out['data']['total'], 2)
        self.assertEqual(out['data']['counts']['unresolved'], 0)
        self.assertEqual((run_dir / 'input' / 'report.md').read_bytes(), raw)
        first_finding = self.read_json(
            run_dir / 'findings' / 'FIND-001' / 'finding.json')
        second_finding = self.read_json(
            run_dir / 'findings' / 'FIND-002' / 'finding.json')
        self.assertEqual(first_finding['source'], 'MARKDOWN')
        self.assertEqual(first_finding['original_text'], first)
        self.assertEqual(first_finding['text'], first)
        self.assertEqual(first_finding['source_ref'],
                         f'chars:{start1}-{end1}')
        self.assertEqual(first_finding['readiness'], 'READY')
        self.assertEqual(second_finding['original_text'], second)
        self.assertEqual(second_finding['source_ref'],
                         f'chars:{start2}-{end2}')
        self.assertEqual(second_finding['locations'][0]['start_line'], 30)

    def test_natural_language_alias_imports_text_source_and_is_idempotent(self):
        _init, run_dir = self.init()
        text = '第一句：整数溢出。\nSecond: null pointer dereference.\n'
        first = '第一句：整数溢出。'
        second = 'Second: null pointer dereference.'
        start1, end1 = text.index(first), text.index(first) + len(first)
        start2, end2 = text.index(second), text.index(second) + len(second)
        mapping = [
            {'start': start1, 'end': end1,
             **flat_context(path='src/a.c', line=1)},
            {'start': start2, 'end': end2,
             **flat_context(path='src/b.c', line=2)},
        ]
        mapping_text = json.dumps(mapping, ensure_ascii=False)
        out = self.call('import', '--format', 'text', '--stdin',
                        '--mapping', mapping_text, stdin=text)
        self.assertEqual(out['data']['total'], 2)
        finding = self.read_json(
            run_dir / 'findings' / 'FIND-001' / 'finding.json')
        self.assertEqual(finding['source'], 'NATURAL_LANGUAGE')
        self.assertEqual(finding['original_text'], first)
        self.assertEqual((run_dir / 'input' / 'report.txt').read_text('utf-8'),
                         text)
        record = self.read_json(run_dir / 'import.json')
        self.assertEqual(record['format'], 'text')
        snapshot = self.tree_snapshot(self.workspace)
        again = self.call('import', '--format', 'natural', '--stdin',
                          '--mapping', mapping_text, stdin=text)
        self.assertEqual(again['data']['counts'], out['data']['counts'])
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual(
            self.read_json(run_dir / 'findings' / 'FIND-002' / 'finding.json')
            ['original_text'], second)

    def test_mapping_can_be_read_from_at_file_or_plain_file_path(self):
        _init, run_dir = self.init()
        doc = {'issues': [{'description': 'from mapping file'}]}
        self.write_text('report.json', json.dumps(doc))
        mapping = [{'pointer': '/issues/0/description', **flat_context()}]
        mapping_path = self.root / 'map.json'
        mapping_path.write_text(json.dumps(mapping), encoding='utf-8')
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', '@' + str(mapping_path))
        self.assertEqual(out['data']['total'], 1)
        snapshot = self.tree_snapshot(self.workspace)
        # Same parsed mapping, supplied as a plain path: idempotent.
        again = self.call('import', '--format', 'json', '--file',
                          'report.json', '--mapping', str(mapping_path))
        self.assertEqual(again['data']['counts'], out['data']['counts'])
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual(
            self.read_json(run_dir / 'input' / 'mapping.json'), mapping)

    def test_sarif_rejects_mapping_and_other_formats_require_it(self):
        self.init()
        sarif = '{"runs":[]}'
        out = self.call('import', '--format', 'sarif', '--stdin',
                        '--mapping', '[]', stdin=sarif, code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        for fmt, stdin in (('json', '{}'), ('markdown', '# x'),
                           ('text', 'x'), ('natural', 'x')):
            out = self.call('import', '--format', fmt, '--stdin',
                            stdin=stdin, code=2)
            self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_input_source_selection_is_exactly_one_and_errors_do_not_leak_text(self):
        self.init()
        self.write_text('r.sarif', '{"runs":[]}')
        both = self.call('import', '--format', 'sarif', '--file', 'r.sarif',
                         '--stdin', stdin='{"runs":[]}', code=2)
        self.assertEqual(both['errors'][0]['code'], 'BAD_ARGUMENTS')
        neither = self.call('import', '--format', 'sarif', code=2)
        self.assertEqual(neither['errors'][0]['code'], 'BAD_ARGUMENTS')
        sentinel = 'SENSITIVE-REPORT-TEXT-9f4e'
        malformed = self.call(
            'import', '--format', 'sarif', '--stdin',
            stdin='{"runs": [], "note": "' + sentinel + '", ', code=2)
        self.assertEqual(malformed['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertNotIn(sentinel, json.dumps(malformed, ensure_ascii=False))
        self.assertNotIn('Traceback', json.dumps(malformed))
        missing = self.call('import', '--format', 'sarif', '--file',
                            'not-there.sarif', code=3)
        self.assertEqual(missing['errors'][0]['code'], 'MISSING_MATERIAL')
        self.assertNotIn('not-there', json.dumps(missing))

    def test_import_before_init_is_missing_material_and_creates_nothing(self):
        before = self.tree_snapshot(self.project)
        out = self.call('import', '--format', 'sarif', '--stdin',
                        stdin='{"runs":[]}', code=3)
        self.assertEqual(out['errors'][0]['code'], 'MISSING_MATERIAL')
        self.assertEqual(self.tree_snapshot(self.project), before)


class ImportValidationTests(CliImportTestCase):
    def _import_markdown_with_mapping(self, mapping, text='abcdef', code=0):
        self.write_text('report.md', text)
        return self.call('import', '--format', 'markdown', '--file',
                         'report.md', '--mapping',
                         json.dumps(mapping, ensure_ascii=False), code=code)

    def test_invalid_ranges_negative_reversed_zero_out_of_bounds_and_bool_are_bad_arguments(self):
        self.init()
        before = self.tree_snapshot(self.workspace)
        bad_ranges = [
            {'start': -1, 'end': 2}, {'start': 2, 'end': 1},
            {'start': 1, 'end': 1}, {'start': 0, 'end': 7},
            {'start': True, 'end': 2}, {'start': 0, 'end': False},
            {'start': 0}, {'end': 2}, {'start': 0.0, 'end': 2},
        ]
        for index, range_part in enumerate(bad_ranges):
            entry = {**range_part, **flat_context()}
            out = self._import_markdown_with_mapping([entry], code=2)
            self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS',
                             (index, range_part))
            self.assertEqual(self.tree_snapshot(self.workspace), before,
                             (index, range_part))

    def test_wrong_expected_slice_is_rejected_against_original_text(self):
        self.init()
        before = self.tree_snapshot(self.workspace)
        entry = {'start': 0, 'end': 3, 'text': 'xyz', **flat_context()}
        out = self._import_markdown_with_mapping([entry], code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_snapshot(self.workspace), before)
        other = {'start': 0, 'end': 3, 'original_text': 'abc',
                 'text': 'abd', **flat_context()}
        out = self._import_markdown_with_mapping([other], code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_snapshot(self.workspace), before)

    def test_mapping_structure_and_inline_json_errors_are_bad_arguments(self):
        self.init()
        self.write_text('report.json', '{}')
        for mapping in ({'pointer': '/x'}, [1], [{'context': {}}],
                        [{'pointer': '/x', 'context': []}],
                        [{'pointer': 'x', **flat_context()}],
                        [{'pointer': '/x', 'context': flat_context(),
                          'path': 'src/a.c'}],
                        [{'pointer': '/x', 'unknown?': 1, 'context': {}}]):
            out = self.call('import', '--format', 'json', '--file',
                            'report.json', '--mapping',
                            json.dumps(mapping), code=2)
            self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS', mapping)
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', 'not json at all', code=3)
        self.assertEqual(out['errors'][0]['code'], 'MISSING_MATERIAL')
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', '{bad json', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', '', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')

    def test_invalid_report_json_and_sarif_shapes_are_bad_arguments(self):
        self.init()
        for fmt, stdin in (('json', '{not json'),
                           ('sarif', '{not json'), ('sarif', '{}'),
                           ('sarif', '{"runs":{}}'),
                           ('sarif', '{"runs":[{"results":{}}]}')):
            args = ('import', '--format', fmt, '--stdin')
            if fmt == 'json':
                args += ('--mapping', '[]')
            out = self.call(*args, stdin=stdin, code=2)
            self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS',
                             (fmt, stdin))

    def test_malformed_utf8_and_oversized_stdin_are_rejected_without_state_change(self):
        self.init()
        before = self.tree_snapshot(self.workspace)
        out = self.call_bytes('import', '--format', 'sarif', '--stdin',
                              stdin=b'{"runs":[]}\xff', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_snapshot(self.workspace), before)

        from cli_intake import MAX_INPUT_BYTES
        oversized = b'x' * (MAX_INPUT_BYTES + 1)
        out = self.call_bytes('import', '--format', 'text', '--stdin',
                              '--mapping', '[]', stdin=oversized, code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_snapshot(self.workspace), before)
        self.assertNotIn('xxxx', json.dumps(out))

    def test_oversized_file_and_oversized_mapping_are_rejected(self):
        self.init()
        from cli_intake import MAX_INPUT_BYTES, MAX_MAPPING_BYTES
        before = self.tree_snapshot(self.workspace)
        self.write_bytes('big.txt', b'x' * (MAX_INPUT_BYTES + 1))
        out = self.call('import', '--format', 'text', '--file', 'big.txt',
                        '--mapping', '[]', code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        mapping_path = self.root / 'big-mapping.json'
        mapping_path.write_bytes(b' ' * (MAX_MAPPING_BYTES + 1))
        self.write_text('small.txt', 'abc')
        out = self.call('import', '--format', 'text', '--file', 'small.txt',
                        '--mapping', '@' + str(mapping_path), code=2)
        self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS')
        self.assertEqual(self.tree_snapshot(self.workspace), before)


class ImportIdempotencyTests(CliImportTestCase):
    def _sarif_file(self, text='first message'):
        doc = sarif_document([sarif_result(text)])
        raw = json.dumps(doc, ensure_ascii=False).encode('utf-8')
        self.write_bytes('report.sarif', raw)
        return raw

    def test_same_import_is_idempotent_and_changed_report_conflicts_without_changes(self):
        _init, run_dir = self.init()
        raw = self._sarif_file()
        first = self.call('import', '--format', 'sarif', '--file',
                          'report.sarif')
        state_after = self.read_json(run_dir / 'state.json')
        record_after = self.read_json(run_dir / 'import.json')
        snapshot = self.tree_snapshot(self.workspace)
        again = self.call('import', '--format', 'sarif', '--file',
                          'report.sarif')
        self.assertEqual(again['data'], first['data'])
        self.assertEqual(again['run_id'], first['run_id'])
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual(self.read_json(run_dir / 'state.json'), state_after)
        self.assertEqual(self.read_json(run_dir / 'import.json'), record_after)
        self.assertEqual(list(self.read_json(run_dir / 'state.json')['findings']),
                         ['FIND-001'])
        self.assertEqual(self.call('list')['data']['total'], 1)

        changed = json.dumps(
            sarif_document([sarif_result('changed message')]),
            ensure_ascii=False).encode('utf-8')
        self.write_bytes('report.sarif', changed)
        conflict = self.call('import', '--format', 'sarif', '--file',
                             'report.sarif', code=3)
        self.assertEqual(conflict['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertNotIn('changed message', json.dumps(conflict,
                                                       ensure_ascii=False))
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual((run_dir / 'input' / 'report.sarif.json').read_bytes(),
                         raw)

    def test_changed_mapping_or_format_conflicts_and_keeps_original_findings(self):
        _init, run_dir = self.init()
        doc = {'issues': [{'description': 'A'}]}
        self.write_text('report.json', json.dumps(doc))
        mapping = [{'pointer': '/issues/0/description', **flat_context()}]
        first = self.call('import', '--format', 'json', '--file',
                          'report.json', '--mapping', json.dumps(mapping))
        snapshot = self.tree_snapshot(self.workspace)
        changed_mapping = [{'pointer': '/issues/0/description',
                            **flat_context(path='src/changed.c')}]
        conflict = self.call(
            'import', '--format', 'json', '--file', 'report.json',
            '--mapping', json.dumps(changed_mapping), code=3)
        self.assertEqual(conflict['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        other_format = self.call(
            'import', '--format', 'text', '--file', 'report.json',
            '--mapping', '[]', code=3)
        self.assertEqual(other_format['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual(self.call('list')['data']['total'], 1)
        self.assertEqual(self.read_json(run_dir / 'import.json')['format'],
                         'json')
        self.assertEqual(first['data']['total'], 1)

    def test_tampered_input_snapshot_is_detected_on_idempotent_reimport(self):
        _init, run_dir = self.init()
        self._sarif_file()
        self.call('import', '--format', 'sarif', '--file', 'report.sarif')
        snapshot_path = run_dir / 'input' / 'report.sarif.json'
        snapshot_path.write_bytes(b'{"runs":[]}')
        before = self.tree_snapshot(self.workspace)
        conflict = self.call('import', '--format', 'sarif', '--file',
                             'report.sarif', code=3)
        self.assertEqual(conflict['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_snapshot(self.workspace), before)

    def test_import_refuses_state_that_already_has_findings_without_a_record(self):
        _init, run_dir = self.init()
        state_path = run_dir / 'state.json'
        document = state.load_state(state_path)
        state.add_finding(document, 'FIND-001', path=state_path)
        before = self.tree_snapshot(self.workspace)
        conflict = self.call(
            'import', '--format', 'sarif', '--stdin',
            stdin=json.dumps(sarif_document([sarif_result()])), code=3)
        self.assertEqual(conflict['errors'][0]['code'], 'STATE_CONFLICT')
        self.assertEqual(self.tree_snapshot(self.workspace), before)

    def test_same_message_with_different_locations_stays_separate_and_exact_duplicates_link(self):
        _init, run_dir = self.init()
        text = 'same message'
        doc = {'issues': [{'description': text} for _ in range(4)]}
        mapping = [
            {'pointer': '/issues/0/description', **flat_context(path='src/a.c')},
            {'pointer': '/issues/1/description', **flat_context(path='src/b.c')},
            {'pointer': '/issues/2/description', **flat_context(path='src/a.c')},
            {'pointer': '/issues/3/description', **flat_context(path='src/a.c')},
        ]
        self.write_text('report.json', json.dumps(doc))
        out = self.call('import', '--format', 'json', '--file', 'report.json',
                        '--mapping', json.dumps(mapping))
        self.assertEqual(out['data']['total'], 4)
        self.assertEqual(out['data']['counts']['duplicates'], 2)
        items = self.call('list')['data']['items']
        self.assertEqual([item['duplicate_of'] for item in items],
                         [None, None, 'FIND-001', 'FIND-001'])
        self.assertEqual(items[1]['duplicate_of'], None)
        self.assertEqual(len(items), 4)
        self.assertEqual(self.call('list')['data']['total'], 4)
        self.assertEqual(out['data']['counts']['by_readiness']['READY'], 4)
        identities = []
        for index in range(1, 5):
            finding = self.read_json(
                run_dir / 'findings' / f'FIND-{index:03d}' / 'finding.json')
            identities.append(finding.get('identity'))
        self.assertEqual(identities[0], identities[2])
        self.assertNotEqual(identities[0], identities[1])
        self.assertEqual(identities[0], identities[3])


class ReadOnlyQueryTests(CliImportTestCase):
    def test_list_pagination_numeric_order_and_bounds(self):
        _init, _run_dir = self.init()
        self.import_json([f'claim {index}' for index in range(5)])
        default = self.call('list')
        self.assertEqual(default['data']['total'], 5)
        self.assertEqual(default['data']['limit'], 100)
        self.assertEqual(default['data']['offset'], 0)
        self.assertEqual([item['id'] for item in default['data']['items']],
                         [f'FIND-{i:03d}' for i in range(1, 6)])
        page = self.call('list', '--limit', '2')
        self.assertEqual((page['data']['total'], page['data']['limit'],
                          page['data']['offset']), (5, 2, 0))
        self.assertEqual([item['id'] for item in page['data']['items']],
                         ['FIND-001', 'FIND-002'])
        page = self.call('list', '--limit', '2', '--offset', '2')
        self.assertEqual([item['id'] for item in page['data']['items']],
                         ['FIND-003', 'FIND-004'])
        page = self.call('list', '--limit', '10', '--offset', '4')
        self.assertEqual([item['id'] for item in page['data']['items']],
                         ['FIND-005'])
        beyond = self.call('list', '--offset', '99')
        self.assertEqual(beyond['data']['items'], [])
        self.assertEqual(beyond['data']['total'], 5)
        zero = self.call('list', '--limit', '0')
        self.assertEqual(zero['data']['items'], [])
        self.assertEqual(zero['data']['total'], 5)
        for args in (('--limit', '-1'), ('--offset', '-1'),
                     ('--limit', 'not-a-number'), ('--limit='),
                     ('--offset', '1.5')):
            bad = self.call('list', *args, code=2)
            self.assertEqual(bad['errors'][0]['code'], 'BAD_ARGUMENTS', args)

    def test_boolean_limit_and_offset_are_bad_arguments_at_the_api(self):
        self.init()
        import cli_intake
        from rtc import CommandError
        for change in ({'limit': True}, {'offset': True},
                       {'limit': False}, {'offset': -1}):
            with self.assertRaises(CommandError) as caught:
                cli_intake.list_findings(str(self.project), **change)
            self.assertEqual(caught.exception.code, 'BAD_ARGUMENTS', change)

    def test_show_returns_full_finding_paths_and_stage_status(self):
        _init, run_dir = self.init()
        doc = {'issues': [{'description': '  detail claim  '}]}
        self.write_text('report.json', json.dumps(doc))
        mapping = [{'pointer': '/issues/0/description', **flat_context()}]
        self.call('import', '--format', 'json', '--file', 'report.json',
                  '--mapping', json.dumps(mapping))
        stored = self.read_json(run_dir / 'findings' / 'FIND-001' /
                                'finding.json')
        out = self.call('show', 'FIND-001')
        self.assertEqual(out['run_id'], self.call('status')['run_id'])
        data = out['data']
        self.assertEqual(data['finding'], stored)
        self.assertEqual(data['finding']['original_text'], '  detail claim  ')
        self.assertEqual(data['status'], 'PENDING')
        self.assertEqual(data['stages']['static']['status'], 'PENDING')
        self.assertEqual(data['stages']['judge']['attempt'], 0)
        self.assertEqual(data['paths']['finding'],
                         'findings/FIND-001/finding.json')
        self.assertEqual(data['paths']['input'], 'input/report.json')
        self.assertEqual(data['paths']['mapping'], 'input/mapping.json')
        self.assertEqual(data['paths']['diagnostics'], 'import_result.json')
        self.assertEqual(data['paths']['import'], 'import.json')
        self.assertEqual(data['paths']['state'], 'state.json')

    def test_show_missing_and_invalid_ids_and_list_without_run(self):
        self.init()
        self.import_json(['one'])
        missing = self.call('show', 'FIND-999', code=3)
        self.assertEqual(missing['errors'][0]['code'], 'MISSING_MATERIAL')
        for bad in ('FIND-abc', '../FIND-001', 'FIND 001', 'FIND-'):
            out = self.call('show', bad, code=2)
            self.assertEqual(out['errors'][0]['code'], 'BAD_ARGUMENTS', bad)
        before = self.tree_snapshot(self.project)
        empty = self.root / 'empty-project'
        empty.mkdir()
        no_run = self.call('list', root=empty, code=3)
        self.assertEqual(no_run['errors'][0]['code'], 'MISSING_MATERIAL')
        no_show = self.call('show', 'FIND-001', root=empty, code=3)
        self.assertEqual(no_show['errors'][0]['code'], 'MISSING_MATERIAL')
        self.assertEqual(self.tree_snapshot(self.project), before)

    def test_explicit_run_is_honored_and_queries_are_read_only(self):
        first, first_dir = self.init()
        self.import_json(['older claim'], run_id=first['run_id'])
        second, second_dir = self.init()
        self.assertEqual(self.call('list')['run_id'], second['run_id'])
        self.assertEqual(self.call('list')['data']['items'], [])
        self.assertEqual(self.call('list', '--run', first['run_id'])['run_id'],
                         first['run_id'])
        self.assertEqual(
            [item['id'] for item in
             self.call('list', '--run', first['run_id'])['data']['items']],
            ['FIND-001'])
        self.assertEqual(
            self.call('show', '--run', first['run_id'], 'FIND-001')['run_id'],
            first['run_id'])
        missing_on_latest = self.call('show', 'FIND-001', code=3)
        self.assertEqual(missing_on_latest['errors'][0]['code'],
                         'MISSING_MATERIAL')
        snapshot = self.tree_snapshot(self.workspace)
        self.call('list')
        self.call('list', '--run', first['run_id'], '--limit', '1')
        self.call('show', 'FIND-001', '--run', first['run_id'])
        self.call('status')
        self.assertEqual(self.tree_snapshot(self.workspace), snapshot)
        self.assertEqual(first_dir.name, first['run_id'])
        self.assertEqual(second_dir.name, second['run_id'])


class ImportRollbackTests(CliImportTestCase):
    SARIF = '{"runs":[{"results":[{"ruleId":"R1","message":{"text":"A"},' \
            '"locations":[{"physicalLocation":{' \
            '"artifactLocation":{"uri":"src/a.c"},' \
            '"region":{"startLine":1}}}]}]}]}'

    def test_failed_writes_during_import_leave_no_partial_artifacts(self):
        for target in ('import.json', 'finding.json', 'import_result.json',
                       'state.json'):
            with self.subTest(target=target):
                _init, run_dir = self.init()
                before = self.tree_snapshot(self.workspace)
                script = self.failure_script(target)
                out = self.call_script(script, 'import', '--format', 'sarif',
                                       '--stdin', stdin=self.SARIF, code=4)
                self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
                self.assertEqual(self.tree_snapshot(self.workspace), before)
                self.assertEqual(self.call('list')['data']['items'], [])
                retry = self.call('import', '--format', 'sarif', '--stdin',
                                  stdin=self.SARIF)
                self.assertEqual(retry['data']['total'], 1)
                self.assertEqual(self.call('list')['data']['total'], 1)
                self.assertTrue(run_dir.is_dir())

    def test_failure_after_state_replace_restores_previous_state(self):
        _init, run_dir = self.init()
        before = self.tree_snapshot(self.workspace)
        script = self.failure_script('state.json', after=True)
        out = self.call_script(script, 'import', '--format', 'sarif',
                               '--stdin', stdin=self.SARIF, code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        after = self.tree_snapshot(self.workspace)
        self.assertEqual({key: value[:2] if value[0] == 'file' else value
                          for key, value in after.items()},
                         {key: value[:2] if value[0] == 'file' else value
                          for key, value in before.items()})
        self.assertEqual(self.read_json(run_dir / 'state.json')['findings'], {})
        self.assertFalse((run_dir / 'import.json').exists())
        self.assertFalse((run_dir / 'input' / 'report.sarif.json').exists())
        self.assertEqual(self.call('list')['data']['items'], [])

    def test_failure_when_replacing_a_finding_dir_is_also_rolled_back(self):
        _init, run_dir = self.init()
        before = self.tree_snapshot(self.workspace)
        script = self.failure_script('findings/FIND-001/finding.json')
        out = self.call_script(script, 'import', '--format', 'sarif',
                               '--stdin', stdin=self.SARIF, code=4)
        self.assertEqual(out['errors'][0]['code'], 'IO_ERROR')
        self.assertEqual(self.tree_snapshot(self.workspace), before)
        self.assertFalse((run_dir / 'findings' / 'FIND-001').exists())


if __name__ == '__main__':
    unittest.main()

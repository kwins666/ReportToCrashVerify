"""Native Chinese offline report rendering (v0.3 Task 11).

All fields come from the already allowlisted public rows and fixed labels.
No external resources, report prose, raw logs or script interpolation.
"""
from __future__ import annotations

import html
import json
from collections.abc import Mapping

from crash_stack import format_excerpt

LABELS = {
    'CONFIRMED': '已确认', 'LIKELY_TRUE': '可能成立', 'INCONCLUSIVE': '证据不足',
    'LIKELY_FALSE': '可能不成立', 'FALSE_POSITIVE': '假阳性',
    'STATIC_ONLY': '仅静态证据', 'DYNAMIC_ONLY': '仅动态证据', 'BOTH': '静态与动态证据',
    'SKIPPED': '已跳过', 'FAILED': '失败', 'BLOCKED': '受阻', 'COMPLETED': '已完成',
    'PENDING': '待处理', 'NOT_RECORDED': '无记录', 'MISSING': '缺失', 'NONE': '无确认依据',
    'REPRODUCED': '已复现', 'NOT_REPRODUCED': '未复现', 'NOT_COVERED': '未覆盖',
    'COVERAGE_UNKNOWN': '覆盖情况未知', 'BUILD_FAILED': '构建失败',
    'EXECUTION_FAILED': '执行失败', 'NOT_APPLICABLE': '不适用', 'SUPPORTED': '支持',
    'UNKNOWN': '未知', 'INCOMPLETE': '未完成', 'VERIFIED': '已验证',
    'NOT_PROVIDED': '未提供', 'AVAILABLE': '可用', 'COVERED_CLAIM': '有覆盖声明',
}


def _esc(value):
    if value is None:
        text = '—'
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    return html.escape(text, quote=True)


def display(value):
    return LABELS.get(value, '—' if value is None else str(value))


def _crash_stack_section(row):
    """Render a reviewed crash-stack excerpt as escaped, wrapped HTML."""
    value = row.get('crash_stack')
    if not isinstance(value, Mapping):
        return ''
    try:
        excerpt = format_excerpt(
            value, omitted_label='…… 省略 {count} 帧 ……')
    except (KeyError, TypeError, AttributeError):
        return ''
    caption = '来源：' + str(value.get('source_log_ref'))
    labels = []
    spans = value.get('source_spans')
    if isinstance(spans, (list, tuple)):
        for span in spans:
            if not isinstance(span, Mapping):
                continue
            part = span.get('part')
            start = span.get('start_line')
            end = span.get('end_line')
            if part is None or start is None:
                continue
            label = f'{part} {start}'
            if end is not None and end != start:
                label += f'-{end}'
            labels.append(label)
    if labels:
        caption += '（' + '；'.join(labels) + '）'
    return (
        '<section class="crash-stack-section">'
        '<h4>Sanitizer 崩溃栈</h4>'
        f'<pre>{_esc(excerpt)}</pre>'
        f'<p class="muted">{_esc(caption)}</p>'
        '</section>')


def render_summary(rows, summary, *, metadata=None, dimensions=None):
    rows = list(rows)
    dimensions = dimensions or {}
    html_parts = [
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>离线验证报告</title><style>',
        'body{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:75rem;line-height:1.6;padding:0 1rem}',
        'table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccd5e0;padding:.4rem;text-align:left;vertical-align:top}',
        'code{background:#eef2f7;padding:.1rem .25rem;border-radius:.2rem}',
        'pre{white-space:pre-wrap;overflow-wrap:anywhere}@media print{body{margin:0}}',
        '</style></head><body><main><h1>离线验证报告</h1>',
        f'<p>运行 <code>{_esc(metadata.get("run_id") if metadata else None)}</code> · 证据裁决库 v0.3</p>',
        '<h2>总览</h2><table><tbody>',
        f'<tr><th>记录总数</th><td>{summary.get("total_records", len(rows))}</td></tr>',
        f'<tr><th>独立问题</th><td>{summary.get("unique_primaries", 0)}</td></tr>',
        f'<tr><th>重复记录</th><td>{summary.get("duplicates", 0)}</td></tr>',
        f'<tr><th>未完成</th><td>{summary.get("incomplete", 0)}</td></tr></tbody></table>',
        '<h2>最终裁决</h2><ul>',
    ]
    for key, count in (summary.get('verdict_distribution') or {}).items():
        html_parts.append(f'<li>{_esc(display(key))} ({_esc(key)}): {count}</li>')
    html_parts.append('</ul><h2>七维度概览</h2>')
    html_parts.append('<table><thead><tr><th>问题</th><th>版本适用性</th><th>静态</th><th>动态执行</th><th>覆盖</th><th>历史证据</th><th>完整性</th><th>综合裁决</th></tr></thead><tbody>')
    for row in rows:
        dim = (dimensions.get(row['id']) or {}).get('dimensions', {})
        html_parts.append('<tr>' + ''.join('<td>' + _esc(v) + '</td>' for v in (
            _esc(row.get('id')),
            display((dim.get('version_applicability') or {}).get('status')),
            display((dim.get('static_review') or {}).get('status')),
            display((dim.get('dynamic_execution') or {}).get('status')),
            display((dim.get('coverage') or {}).get('status')),
            display((dim.get('historical_evidence') or {}).get('status')),
            display((dim.get('integrity') or {}).get('status')),
            display((dim.get('final_verdict') or {}).get('status')),
        )) + '</tr>')
    html_parts.append('</tbody></table><h2>问题明细</h2>')
    for row in rows:
        fid = row['id']
        page = 'findings/' + fid + '.html'
        html_parts.append(f'<section id="{_esc(fid)}"><h3>{_esc(fid)} · {_esc(row.get("title"))}</h3>')
        html_parts.append(f'<p><a href="{_esc(page)}">查看独立详情页</a></p>')
        html_parts.append('<table><tbody>')
        for label, value in (('最终裁决', display(row.get('final_verdict')) + ' / ' + str(row.get('final_verdict') or '未完成')),
                             ('确认依据', display(row.get('confirmation_type'))),
                             ('静态审查', display(row.get('static_status')) + ' / ' + display(row.get('static_verdict'))),
                             ('动态审查', display(row.get('dynamic_status')) + ' / ' + display(row.get('dynamic_verdict'))),
                             ('版本', row.get('version')),
                             ('证据引用', row.get('evidence_refs'))):
            html_parts.append(f'<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>')
        html_parts.append('</tbody></table>')
        html_parts.append(_crash_stack_section(row))
        html_parts.append('</section>')
    html_parts.append('<p>本报告由离线证据生成；未执行的验证不表示已通过。打印或另存为 PDF 是浏览器派生的副本。</p>')
    html_parts.append('</main></body></html>\n')
    return ''.join(html_parts)


def render_finding(row, dimension):
    d = dimension.get('dimensions', {}) if isinstance(dimension, dict) else {}
    title = str(row.get('title') or '')
    body = ['<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f'<title>{_esc(row.get("id"))} · {_esc(title)}</title><style>body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:70rem;line-height:1.7;padding:0 1rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccd5e0;padding:.5rem;text-align:left}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}@media print{{body{{margin:0}}}}</style></head><body><main>',
            f'<p><a href="../summary.html">返回总览</a></p><h1>{_esc(row.get("id"))} · {_esc(title)}</h1>',
            '<h2>结论摘要</h2><p>综合裁决：' + _esc(display(row.get('final_verdict'))) + ' / ' + _esc(row.get('final_verdict') or '未完成') + '。确认依据：' + _esc(display(row.get('confirmation_type'))) + '。</p>',
            '<p>版本适用性：' + _esc(display((d.get('version_applicability') or {}).get('status'))) + '。静态审查：' + _esc(display((d.get('static_review') or {}).get('status'))) + '。动态执行：' + _esc(display((d.get('dynamic_execution') or {}).get('status'))) + '。</p>',
            '<h2>七维度</h2><table><thead><tr><th>维度</th><th>状态</th></tr></thead><tbody>']
    for key, label in (('version_applicability','版本适用性'),('static_review','静态审查'),('dynamic_execution','动态验证'),
                       ('coverage','覆盖情况'),('historical_evidence','历史证据'),('integrity','证据完整性'),('final_verdict','综合裁决')):
        body.append(f'<tr><td>{label}</td><td>{_esc(display((d.get(key) or {}).get("status")))}</td></tr>')
    body.append('</tbody></table><h2>证据与引用</h2><ul>')
    for ref in row.get('evidence_refs') or []:
        body.append(f'<li><code>{_esc(ref)}</code></li>')
    body.append('</ul>')
    body.append(_crash_stack_section(row))
    body.append('<p>未执行或证据不足均如实保留；证据完整性不代表漏洞不存在。</p></main></body></html>\n')
    return ''.join(body)


__all__ = ['render_summary', 'render_finding', 'display', 'LABELS']

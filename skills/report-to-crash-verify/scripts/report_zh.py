"""Native Chinese offline report rendering (v0.3 Task 11).

All fields come from the already allowlisted public rows and fixed labels.
No external resources, report prose, raw logs or script interpolation.
"""
from __future__ import annotations

import html
import json
from collections.abc import Mapping

import attribution as attribution_module
from crash_stack import format_excerpt, issue_label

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

_ATTRIBUTION_STATE_LABELS = {
    'PENDING': '待对照',
    'AGREED': '已一致',
    'UNDETERMINED': '无法确定',
    'ATTRIBUTION_CONFLICT': '存在归属争议',
    'ADJUDICATED': '已人工裁定',
    'STALE': '已过期',
}
_ATTRIBUTION_OWNER_LABELS = {
    'TARGET': '目标程序',
    'HARNESS': '测试框架',
    'DEPENDENCY': '依赖项',
    'SANITIZER': 'Sanitizer',
    'ENVIRONMENT': '环境',
    'MIXED': '混合责任',
    'UNDETERMINED': '无法确定',
}
_ATTRIBUTION_CONFIDENCE_LABELS = {
    'LOW': '低',
    'MEDIUM': '中',
    'HIGH': '高',
}
_ATTRIBUTION_DISAGREEMENT_LABELS = {
    'owner': '责任归属',
    'confidence': '置信度',
    'public_basis': '公开依据',
}
_ATTRIBUTION_STALE_REASON_LABELS = {
    'INDEXED_RECORD_MISSING': '索引记录缺失',
    'SUPERSEDES_MISSING': '被取代的裁定缺失',
    'SUPERSEDES_DIGEST_MISMATCH': '被取代的裁定摘要不匹配',
    'SUPERSEDES_KIND': '被取代的记录类型无效',
    'MATERIALS_CHANGED': '材料已变化',
    'REVIEW_REF_MISSING': '审查引用缺失',
    'REVIEW_REF_DIGEST_MISMATCH': '审查引用摘要不匹配',
    'REVIEW_REF_KIND': '审查引用类型无效',
    'REVIEW_ROLES_INVALID': '审查角色无效',
    'COMPARISON_MISSING': '对照记录缺失',
    'COMPARISON_DIGEST_MISMATCH': '对照记录摘要不匹配',
    'COMPARISON_KIND': '对照记录类型无效',
    'COMPARISON_OPINIONS_MISMATCH': '对照意见不匹配',
    'COMPARISON_STALE': '对照已过期',
    'DEPENDENCIES_CHANGED': '依赖材料已变化',
}
_ATTRIBUTION_NO_OWNER_STATES = frozenset((
    'PENDING', 'ATTRIBUTION_CONFLICT', 'STALE',
))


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


def _public_attribution(row):
    if not isinstance(row, Mapping):
        return None
    value = row.get('attribution')
    if not isinstance(value, Mapping):
        return None
    try:
        return attribution_module.public_status(value)
    except (TypeError, ValueError):
        return None


def _attribution_label(labels, value):
    if not isinstance(value, str) or not value:
        return '不可用'
    label = labels.get(value)
    if label is None:
        return value
    return f'{label}（{value}）'


def _attribution_counts(rows):
    pending_ids = []
    other_needs_review = 0
    for row in rows:
        public = _public_attribution(row)
        if public is None:
            continue
        if public.get('human_pending') is True:
            pending_ids.append(str(row.get('id', '')))
        elif public.get('needs_review') is True:
            other_needs_review += 1
    return {
        'human_pending': len(pending_ids),
        'pending_ids': sorted(pending_ids),
        'other_needs_review': other_needs_review,
    }


def _attribution_section(row):
    """Render the independent attribution review section as escaped HTML."""
    public = _public_attribution(row)
    if public is None:
        return ''
    state = public['review_state']
    no_owner = state in _ATTRIBUTION_NO_OWNER_STATES
    state_text = _esc(_attribution_label(_ATTRIBUTION_STATE_LABELS, state))
    owner = public.get('current_owner')
    if no_owner or owner is None:
        owner_text = '不可用'
    else:
        owner_text = _esc(
            _attribution_label(_ATTRIBUTION_OWNER_LABELS, owner))
    confidence = public.get('confidence')
    if no_owner or confidence is None:
        confidence_text = '不可用'
    else:
        confidence_text = _esc(
            _attribution_label(_ATTRIBUTION_CONFIDENCE_LABELS, confidence))
    basis = public.get('public_basis')
    if isinstance(basis, str) and basis:
        basis_text = _esc(basis)
    elif no_owner:
        basis_text = '不可用'
    else:
        basis_text = '未提供'
    difference = public.get('public_difference')
    if isinstance(difference, str) and difference:
        difference_text = _esc(difference)
    else:
        difference_text = '无'
    fields = public.get('disagreement_fields')
    if isinstance(fields, (list, tuple)) and fields:
        field_text = _esc('、'.join(
            _attribution_label(_ATTRIBUTION_DISAGREEMENT_LABELS, field)
            for field in fields if isinstance(field, str)))
    else:
        field_text = '无'
    codes = public.get('stale_reason_codes')
    if isinstance(codes, (list, tuple)) and codes:
        code_text = _esc('、'.join(
            _attribution_label(_ATTRIBUTION_STALE_REASON_LABELS, code)
            for code in codes if isinstance(code, str)))
    else:
        code_text = '无'
    rows = [
        ('审查状态', state_text),
        ('当前责任归属', owner_text),
        ('置信度', confidence_text),
        ('公开依据', basis_text),
        ('公开分歧', difference_text),
        ('分歧字段', field_text),
        ('待人工裁定',
         '是' if public.get('human_pending') is True else '否'),
        ('需要复核',
         '是' if public.get('needs_review') is True else '否'),
        ('尚未解决', '是' if public.get('unresolved') is True else '否'),
        ('过期原因码', code_text),
    ]
    table_rows = ''.join(
        f'<tr><th scope="row">{label}</th><td>{value}</td></tr>'
        for label, value in rows)
    return (
        '<section class="attribution-review-section">'
        '<h4>崩溃归属审查</h4>'
        f'<table class="attribution-review"><tbody>{table_rows}</tbody></table>'
        '</section>')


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
    issue = (issue_label(value)
             if isinstance(value.get('error_type'), str) else None)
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
    symbolization = value.get('symbolization')
    annotations = value.get('source_annotations')
    if isinstance(symbolization, Mapping) and isinstance(annotations, list):
        shown = len(value.get('head_frames', [])) + len(value.get('tail_frames', []))
        tool = symbolization.get('tool')
        version = symbolization.get('tool_version')
        caption += (
            f'；符号化 {len(annotations)}/{shown} 帧'
            f'（{tool} {version}）')
    issue_html = (
        f'<p class="crash-stack-kind">问题类型：{_esc(issue)}</p>'
        if issue else '')
    return (
        '<section class="crash-stack-section">'
        '<h4>Sanitizer 崩溃栈</h4>'
        f'{issue_html}'
        f'<pre>{_esc(excerpt)}</pre>'
        f'<p class="muted">{_esc(caption)}</p>'
        '</section>')


def render_summary(rows, summary, *, metadata=None, dimensions=None):
    rows = list(rows)
    dimensions = dimensions or {}
    # Validation reproduces archived report bytes. Legacy runs recorded RTC
    # 0.2.0 but their localized header used the literal label v0.3.
    version = (metadata or {}).get('rtc_version')
    if version in (None, '0.2.0'):
        version = '0.3'
    attribution_counts = _attribution_counts(rows)
    pending_ids = ', '.join(attribution_counts['pending_ids']) or '无'
    html_parts = [
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>离线验证报告</title><style>',
        'body{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:75rem;line-height:1.6;padding:0 1rem}',
        'table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccd5e0;padding:.4rem;text-align:left;vertical-align:top}',
        'code{background:#eef2f7;padding:.1rem .25rem;border-radius:.2rem}',
        'pre{white-space:pre-wrap;overflow-wrap:anywhere}@media print{body{margin:0}}',
        '</style></head><body><main><h1>离线验证报告</h1>',
        f'<p>运行 <code>{_esc(metadata.get("run_id") if metadata else None)}</code> · 证据裁决库 v{_esc(version)}</p>',
        '<h2>总览</h2><table><tbody>',
        f'<tr><th>记录总数</th><td>{summary.get("total_records", len(rows))}</td></tr>',
        f'<tr><th>独立问题</th><td>{summary.get("unique_primaries", 0)}</td></tr>',
        f'<tr><th>重复记录</th><td>{summary.get("duplicates", 0)}</td></tr>',
        f'<tr><th>未完成</th><td>{summary.get("incomplete", 0)}</td></tr>',
        f'<tr><th>待裁定归属冲突</th><td>{attribution_counts["human_pending"]}</td></tr>',
        f'<tr><th>待裁定问题编号</th><td>{_esc(pending_ids)}</td></tr>',
        f'<tr><th>其他归属待复核</th><td>{attribution_counts["other_needs_review"]}</td></tr>',
        '</tbody></table>',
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
        quality = row.get('quality')
        if isinstance(quality, Mapping):
            html_parts.append(
                '<tr><th>质量策略</th><td>' + _esc(
                    f"{quality.get('policy')} / {quality.get('profile') or '无画像'} / "
                    f"{quality.get('eligibility')}") + '</td></tr>')
            reasons = quality.get('reasons')
            if isinstance(reasons, list):
                html_parts.append(
                    '<tr><th>质量原因码</th><td>' + _esc(
                        ', '.join(str(code) for code in reasons)) + '</td></tr>')
            html_parts.append(
                '<tr><th>输入绑定 SHA-256</th><td>' + _esc(
                    quality.get('binding_sha256') or '无') + '</td></tr>')
        html_parts.append('</tbody></table>')
        html_parts.append(_crash_stack_section(row))
        html_parts.append(_attribution_section(row))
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
            '<nav><a href="../summary.zh-CN.html">返回总览</a> · '
            '<a href="../summary.html">英文总览</a></nav>',
            f'<h1>{_esc(row.get("id"))} · {_esc(title)}</h1>',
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
    body.append(_attribution_section(row))
    quality = row.get('quality')
    if isinstance(quality, Mapping):
        reasons = quality.get('reasons')
        body.append(
            '<h2>质量证据</h2><table><tbody>'
            '<tr><th>策略</th><td>' + _esc(quality.get('policy')) + '</td></tr>'
            '<tr><th>画像</th><td>' + _esc(quality.get('profile') or '无') + '</td></tr>'
            '<tr><th>资格</th><td>' + _esc(quality.get('eligibility')) + '</td></tr>'
            '<tr><th>原因码</th><td>' + _esc(
                ', '.join(str(code) for code in reasons)
                if isinstance(reasons, list) and reasons else '无') + '</td></tr>'
            '<tr><th>输入绑定 SHA-256</th><td>' + _esc(
                quality.get('binding_sha256') or '无') + '</td></tr>'
            '</tbody></table>')
    body.append('<p>未执行或证据不足均如实保留；证据完整性不代表漏洞不存在。</p></main></body></html>\n')
    return ''.join(body)


__all__ = ['render_summary', 'render_finding', 'display', 'LABELS']

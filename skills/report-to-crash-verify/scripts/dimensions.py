"""Seven-dimensional projection for v0.3 reports (offline pure functions)."""
from __future__ import annotations

from collections.abc import Mapping


_LABELS = {
    'applicable': ('受影响', 'not_applicable', '未发现当前版本受影响'),
}


def build_dimensions(row: Mapping, history=()) -> dict:
    """Return independent dimensions without inventing evidence.

    ``row`` is the existing allowlisted report projection.  Historical
    records never populate current dynamic fields.
    """
    verdict = row.get('final_verdict')
    static = row.get('static_verdict')
    dynamic = row.get('dynamic_verdict')
    dynamic_status = row.get('dynamic_status')
    if verdict is None:
        applicability = 'UNKNOWN'
        applicability_reason = '尚无可信最终裁决，版本适用性无法总结'
    elif verdict in ('FALSE_POSITIVE', 'LIKELY_FALSE'):
        applicability = 'NOT_APPLICABLE'
        applicability_reason = '静态审查未支持当前版本存在报告描述的问题；这不是动态复现结论'
    elif verdict in ('CONFIRMED', 'LIKELY_TRUE'):
        applicability = 'SUPPORTED'
        applicability_reason = '综合证据支持报告描述的问题'
    else:
        applicability = 'UNKNOWN'
        applicability_reason = '综合裁决未决，不能据此判断版本适用性'
    if dynamic_status in ('SKIPPED', 'FAILED', 'BLOCKED') and dynamic is None:
        execution = dynamic_status
    elif dynamic_status == 'COMPLETED' and dynamic:
        execution = 'COMPLETED'
    else:
        execution = dynamic_status or 'NOT_RECORDED'
    coverage = 'UNKNOWN'
    if dynamic == 'NOT_COVERED':
        coverage = 'NOT_COVERED'
    elif dynamic == 'COVERAGE_UNKNOWN':
        coverage = 'COVERAGE_UNKNOWN'
    elif dynamic in ('REPRODUCED', 'NOT_REPRODUCED'):
        coverage = 'COVERED_CLAIM'
    dimensions = {
        'version_applicability': {'status': applicability, 'reason': applicability_reason,
                                  'sources': list(row.get('evidence_refs') or [])},
        'static_review': {'status': static or 'PENDING'},
        'dynamic_execution': {'status': execution, 'verdict': dynamic},
        'coverage': {'status': coverage},
        'historical_evidence': {'status': 'AVAILABLE' if history else 'NOT_PROVIDED',
                                 'count': len(history)},
        'integrity': {'status': 'VERIFIED' if verdict is not None else 'INCOMPLETE'},
        'final_verdict': {'status': verdict or 'INCOMPLETE',
                          'confirmation_type': row.get('confirmation_type') or 'NONE'},
    }
    return {'schema_version': 1, 'finding_id': row.get('id'), 'dimensions': dimensions}


__all__ = ['build_dimensions']

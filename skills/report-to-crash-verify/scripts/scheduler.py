"""Pure, deterministic orchestration for report-to-crash-verify.

This module never starts an Agent, process, build, test, or network request.
It reads only the mappings passed by the caller and returns decisions or job
descriptors.  Callers execute an ``ALLOW``ed operation elsewhere (the offline
MVP has no live runner), collect durable evidence, and checkpoint the state.

Finding actions
---------------
``next_action(static, dynamic, unresolved, reviews, *, evidence_conflict=False,
review_reasons=(), assessment=None)``
    Return the next orchestration action for one finding.  ``static`` and
    ``dynamic`` are branch stage statuses from ``state.STATUSES``:
    ``PENDING``, ``RUNNING``, ``COMPLETED``, ``BLOCKED``, ``FAILED``,
    ``SKIPPED`` or ``INTERRUPTED``.  ``unresolved`` is an exact bool supplied
    by the caller (remaining conflict, invalid evidence, version mismatch,
    missing counter-evidence review, or another unresolved gap); ``reviews``
    is the number of independent review rounds already held and must be the
    exact integer ``0`` or ``1`` (never a bool).  The optional
    ``evidence_conflict`` exact bool, validated distinct ``review_reasons``
    (``verdict.REVIEW_REASONS``) and optional ``assessment`` mapping (the same
    shape accepted by ``verdict.decide_assessment``) also force review.  A
    conflicting assessment is never auto-confirmed.

    ``COMPLETED``, ``FAILED`` and ``SKIPPED`` are terminal branch statuses.
    ``BLOCKED`` is deliberately distinct: it returns ``BLOCKED`` (awaiting
    user action) even when the other branch is terminal.  This is a scheduler
    action, not the verdict ``INCONCLUSIVE`` and not permission to execute.
    ``PENDING``, ``RUNNING`` and ``INTERRUPTED`` return ``WAIT``.  With both
    branches terminal and any trigger (or ``unresolved=True``), the action is
    ``REVIEW`` before one review and ``INCONCLUSIVE`` after it.  With no
    trigger and ``unresolved=False`` it is ``DECIDE``.  Exactly one review is
    permitted; passing ``reviews=2`` or a boolean raises ``ValueError``.
    All arguments are validated before a status shortcut, so invalid flags
    are never hidden by ``BLOCKED`` or ``WAIT``.  This helper does not compute
    or validate a final verdict; use ``final_decision`` for that.

``final_decision(static_verdict, assessment, *, reviews=0, missing_info=())``
    Delegate a final combined verdict to ``verdict.resolve_assessment`` with
    ``independent_review_done=(reviews == 1)``.  The result has exactly
    ``verdict``, ``basis``, ``review_required``, ``review_reasons`` and
    ``missing_info``.  A first unresolved review is ``REVIEW`` (internal
    action, never a final five-way category); the second call with
    ``reviews=1`` is ``INCONCLUSIVE`` and preserves the reasons and gaps.
    Never use it to upgrade an explicit ``INCONCLUSIVE`` action.

Execution limits and jobs
-------------------------
``validate_limits(limits=None, *, platform_limits=None, global_limits=None)``
    Return the effective caps.  Defaults are ``max_agents=4``,
    ``max_parallel_findings=3``, ``max_parallel_builds=1``,
    ``max_parallel_tests=1`` and ``max_parallel_judges=2``.  Each supplied
    layer is an upper bound only (the minimum with defaults is used, so a
    platform or global limit can lower but never raise a cap).  Values are
    exact non-negative ints; zero is valid.  Booleans, floats, negatives,
    strings, missing mappings with unknown keys raise ``ValueError``.
    ``limits`` itself is another upper-bound layer, not a replacement.

    ``max_agents`` counts in-flight agent-driven jobs of kinds ``static``,
    ``test`` and ``judge``.  A ``build`` consumes only the build cap; a
    ``report`` is deterministic rendering and consumes no agent slot.  Every
    job (including builds and reports) counts its finding as active, and a new
    finding needs a free ``max_parallel_findings`` slot.  ``test`` also uses
    the test cap and ``judge`` the judge cap.  Thus zero caps are honoured
    (for example ``max_agents=0`` prevents all static/test/judge jobs while
    an otherwise allowed non-agent build may still be selected).

``make_job(finding_id, kind, *, depends_on=None)``
    Build a fresh canonical job mapping with exactly ``id``, ``finding_id``,
    ``kind``, ``stage``, ``depends_on``, ``context_scope`` and ``inputs``.
    Kinds are ``static``, ``build``, ``test``, ``judge`` and ``report``.
    A test job depends on its build job by default.  IDs are
    ``<finding_id>:<kind>``.  ``context_scope`` is ``STATIC_REVIEWER`` for
    static, ``TEST_REVIEWER`` for build/test, ``JUDGE`` for judge and
    ``REPORT`` for report; static and dynamic reviewer scopes are distinct.
    ``inputs`` is a descriptive list of artifacts, never a command string.

``jobs_for_state(state, *, completed=())``
    Map ``state.ready_actions`` to candidate jobs in state insertion and
    stage order.  ``static`` yields one static job.  ``dynamic`` yields a
    build job and a test job (test waits for its build).  ``judge`` and
    ``report`` are yielded only when ``ready_actions`` says they are
    structurally ready, and are withheld for a finding with a BLOCKED branch
    (awaiting the user) even if ``state.branch_resolved`` treats its recorded
    limitation as resolved for structural readiness.  FAILED and SKIPPED
    terminal limitations are not BLOCKED and do not withhold judge.  Jobs in
    ``completed`` are omitted.  This function validates state through
    ``ready_actions`` and never changes it.

``select_jobs(candidates, running=(), *, completed=(), rotation=0,
limits=None, platform_limits=None, global_limits=None)``
    Select startable jobs from canonical candidates without exceeding the
    effective caps after counting ``running`` jobs.  ``running`` is an
    iterable of canonical job mappings; duplicate running IDs, malformed
    jobs, and IDs present in both running and completed raise ValueError.
    A candidate whose ID is already running or completed is skipped; a
    candidate is eligible only when every dependency ID is in ``completed``
    (mere selection is not completion).  Fairness is round-robin over the
    distinct findings in candidate order: each pass takes at most one job per
    finding, starting at ``rotation`` (a non-negative exact int, modulo the
    finding count), then repeats while capacity remains.  The returned
    mapping is exactly ``{'start': [job, ...], 'rotation': int, 'limits':
    {...}}``.  If nothing is selected the rotation is returned unchanged;
    otherwise it points one past the last finding that received a job.  The
    caller persists that cursor for the next call.  All caps are enforced
    across running plus selected jobs and across all findings.

``schedule(state, running=(), *, completed=(), rotation=0, limits=None,
platform_limits=None, global_limits=None)``
    ``select_jobs(jobs_for_state(state, completed=completed), ...)``.
    Dependencies, state readiness and caps therefore hold together.  This
    only plans; marking a job RUNNING, calling ``execution_gate`` and
    checkpointing results remain explicit caller actions.

``single_agent_plan(finding_ids, *, stages=None)``
    Degradation plan for one agent: a sequential static -> dynamic -> judge
    -> report sequence per finding, each step listing the files it may read
    and the one result file it writes.  The returned mapping contains
    ``mode='SINGLE_AGENT'``, ``independent_review=False``,
    ``context_isolation='WEAKER_SINGLE_AGENT_CONTEXT'``, ``warning`` and
    ``steps``.  The warning explicitly declares weaker context isolation:
    steps are file-separated but share one agent context, so independent
    reviewer isolation must not be claimed.  Static reads never include the
    dynamic result; dynamic reads never include the static result; judge
    reads both; report reads the verdict.  ``stages`` may name a non-empty
    subset of the four stage names for a resumed plan (always emitted in the
    canonical stage order).  No file is created or read by this function.

Retry budgets
-------------
``new_retry_ledger()``, ``retry_allowed(...)`` and ``record_attempt(...)``
    A JSON-safe, caller-persisted ledger with ``version=1`` and one record
    per ``policy.RETRY_KINDS`` entry (including ``judge``).  Each record has
    exact keys ``attempts``, ``last_error`` and ``previous_error``.
    ``attempts`` counts failed attempts for parse/agent/schema/build/execution
    and completed rounds for judge.  ``retry_allowed(ledger, kind, error=None,
    *, new_evidence=False, config=None)`` asks whether another attempt may
    start after the stored history (optionally comparing a new error against
    the stored last one).  ``record_attempt(ledger, kind, error=None, *,
    new_evidence=False, config=None)`` records one failed attempt (or one
    judge round) in a fresh ledger and returns ``(new_ledger, allowed)`` where
    ``allowed`` says whether a further attempt/round is permitted.  Neither
    mutates its input.  Both delegate the actual limit and repeated-error
    policy to ``policy.can_retry``: defaults are parse/agent/schema/build
    retries 2, execution retry 1 and judge rounds 2; two consecutive equal
    non-blank errors with ``new_evidence=False`` stop even when numeric budget
    remains, and new evidence never raises a numeric ceiling.  Errors are
    whitespace-stripped for comparison.  ``retry_limit(kind, *, config=None)``
    is a thin policy delegate.  No real execution or retry is performed here.
"""

from collections.abc import Mapping

import policy
import state as state_module
import verdict


WAIT = 'WAIT'
REVIEW = 'REVIEW'
DECIDE = 'DECIDE'
INCONCLUSIVE = 'INCONCLUSIVE'
BLOCKED = 'BLOCKED'

STATUSES = frozenset(state_module.STATUSES)
TERMINAL_BRANCH_STATUSES = frozenset({'COMPLETED', 'FAILED', 'SKIPPED'})

DEFAULT_LIMITS = {
    'max_agents': 4,
    'max_parallel_findings': 3,
    'max_parallel_builds': 1,
    'max_parallel_tests': 1,
    'max_parallel_judges': 2,
}
LIMIT_KEYS = tuple(DEFAULT_LIMITS)

JOB_KINDS = ('static', 'build', 'test', 'judge', 'report')
AGENT_JOB_KINDS = frozenset({'static', 'test', 'judge'})
_STAGE_FOR_KIND = {
    'static': 'static',
    'build': 'dynamic',
    'test': 'dynamic',
    'judge': 'judge',
    'report': 'report',
}
_CONTEXT_SCOPE = {
    'static': 'STATIC_REVIEWER',
    'build': 'TEST_REVIEWER',
    'test': 'TEST_REVIEWER',
    'judge': 'JUDGE',
    'report': 'REPORT',
}
_JOB_INPUTS = {
    'static': ('finding.json', 'source_snapshot'),
    'build': ('finding.json', 'approved_build_config'),
    'test': ('finding.json', 'environment.json', 'approved_test_records'),
    'judge': ('finding.json', 'static/result.json', 'dynamic/result.json',
              'conflicts.json'),
    'report': ('finding.json', 'static/result.json', 'dynamic/result.json',
               'verdict.json'),
}
_JOB_KEYS = frozenset({
    'id', 'finding_id', 'kind', 'stage', 'depends_on', 'context_scope',
    'inputs',
})

SINGLE_AGENT_CONTEXT_ISOLATION = 'WEAKER_SINGLE_AGENT_CONTEXT'
SINGLE_AGENT_WARNING = (
    'Single-agent degradation: stages run sequentially and read/write '
    'separate files, but share one agent context; context isolation is '
    'weaker than separate static-reviewer, test-reviewer and judge roles. '
    'Do not claim independent context isolation.'
)
_SINGLE_AGENT_READS = {
    'static': ('findings/{id}/finding.json', 'input/report.original'),
    'dynamic': ('findings/{id}/finding.json', 'environment.json',
                'logs/approved-test-record.json'),
    'judge': ('findings/{id}/finding.json',
              'findings/{id}/static/result.json',
              'findings/{id}/dynamic/result.json', 'conflicts.json'),
    'report': ('findings/{id}/finding.json',
               'findings/{id}/static/result.json',
               'findings/{id}/dynamic/result.json',
               'findings/{id}/verdict.json'),
}
_SINGLE_AGENT_WRITES = {
    'static': ('findings/{id}/static/result.json',),
    'dynamic': ('findings/{id}/dynamic/result.json',),
    'judge': ('findings/{id}/verdict.json',),
    'report': ('findings/{id}/report.md',),
}

RETRY_LEDGER_VERSION = 1
RETRY_KINDS = tuple(policy.RETRY_KINDS)
_JUDGE_KIND = 'judge'
_LEDGER_KEYS = frozenset({'version', 'kinds'})
_ATTEMPT_KEYS = frozenset({'attempts', 'last_error', 'previous_error'})
_REVIEW_REASON_SET = frozenset(verdict.REVIEW_REASONS)


def _normalize_reviews(reviews):
    if isinstance(reviews, bool) or not isinstance(reviews, int) \
            or reviews not in (0, 1):
        raise ValueError('reviews must be the integer 0 or 1')
    return reviews


def _normalize_review_reasons(review_reasons):
    if isinstance(review_reasons, (str, bytes, bytearray)):
        raise ValueError('invalid review reasons')
    try:
        reasons = tuple(review_reasons)
    except TypeError:
        raise ValueError('invalid review reasons') from None
    seen = set()
    for reason in reasons:
        if (not isinstance(reason, str)
                or reason not in _REVIEW_REASON_SET
                or reason in seen):
            raise ValueError('invalid review reasons')
        seen.add(reason)
    return reasons


def next_action(static, dynamic, unresolved, reviews, *,
                evidence_conflict=False, review_reasons=(),
                assessment=None):
    """Return WAIT, BLOCKED, REVIEW, INCONCLUSIVE or DECIDE for one finding.

    See the module docstring for the exact status semantics, review bound,
    trigger handling and argument validation.
    """
    for status in (static, dynamic):
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError('invalid branch status')
    if type(unresolved) is not bool:
        raise ValueError('unresolved must be a boolean')
    _normalize_reviews(reviews)
    reasons = _normalize_review_reasons(review_reasons)
    # Validate the exact bool conflict flag and reasons through the same
    # implementation used for verdict routing.
    verdict.decide('INCONCLUSIVE', 'INCONCLUSIVE',
                   evidence_conflict=evidence_conflict,
                   review_reasons=reasons)
    triggered = bool(evidence_conflict) or bool(reasons)
    if assessment is not None:
        if not isinstance(assessment, Mapping):
            raise ValueError('assessment must be a mapping')
        if 'review_reasons' in assessment:
            assessment_reasons = _normalize_review_reasons(
                assessment['review_reasons'])
        else:
            assessment_reasons = ()
        # The adapter validates verdict and the explicit evidence_conflict
        # bool, and would itself route evidence triggers to review.
        verdict.decide_assessment('INCONCLUSIVE', assessment)
        if assessment['evidence_conflict'] or assessment_reasons:
            triggered = True
    if static == 'BLOCKED' or dynamic == 'BLOCKED':
        return BLOCKED
    if (static not in TERMINAL_BRANCH_STATUSES
            or dynamic not in TERMINAL_BRANCH_STATUSES):
        return WAIT
    if unresolved or triggered:
        return INCONCLUSIVE if reviews == 1 else REVIEW
    return DECIDE


def final_decision(static_verdict, assessment, *, reviews=0, missing_info=()):
    """Resolve a final assessment with at most one independent review."""
    _normalize_reviews(reviews)
    return verdict.resolve_assessment(
        static_verdict, assessment,
        independent_review_done=(reviews == 1),
        missing_info=missing_info)


def _limit_layer(value, label):
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError(f'{label} must be a mapping')
    result = {}
    for key, item in value.items():
        if key not in DEFAULT_LIMITS:
            raise ValueError(f'{label} contains an unknown key: {key!r}')
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ValueError(
                f'{label}.{key} must be a non-negative integer')
        result[key] = item
    return result


def validate_limits(limits=None, *, platform_limits=None, global_limits=None):
    """Return effective caps after applying every layer as an upper bound."""
    layers = [DEFAULT_LIMITS]
    for value, label in ((limits, 'limits'),
                         (platform_limits, 'platform_limits'),
                         (global_limits, 'global_limits')):
        layers.append(_limit_layer(value, label))
    return {
        key: min(layer.get(key, DEFAULT_LIMITS[key]) for layer in layers)
        for key in DEFAULT_LIMITS
    }


def _job_id_text(value, label='job id'):
    if not isinstance(value, str) or not value.strip() \
            or value != value.strip():
        raise ValueError(f'{label} must be a non-blank string')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError(f'{label} must be valid UTF-8 text') from None
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f'{label} must not contain control characters')
    return value


def _dependency_ids(depends_on):
    if depends_on is None:
        return []
    if isinstance(depends_on, (str, bytes, bytearray)):
        raise ValueError('depends_on must be an iterable of job ids')
    try:
        items = list(depends_on)
    except TypeError:
        raise ValueError('depends_on must be an iterable of job ids') from None
    result = []
    seen = set()
    for item in items:
        item = _job_id_text(item, 'dependency job id')
        if item in seen:
            raise ValueError('depends_on must not contain duplicates')
        seen.add(item)
        result.append(item)
    return result


def make_job(finding_id, kind, *, depends_on=None):
    """Return a fresh canonical job descriptor for one finding stage/action."""
    state_module.validate_finding_id(finding_id)
    if not isinstance(kind, str) or kind not in JOB_KINDS:
        raise ValueError('unknown job kind')
    job_id = f'{finding_id}:{kind}'
    if depends_on is None:
        depends_on = ([f'{finding_id}:build'] if kind == 'test' else [])
    dependencies = _dependency_ids(depends_on)
    if job_id in dependencies:
        raise ValueError('a job cannot depend on itself')
    return {
        'id': job_id,
        'finding_id': finding_id,
        'kind': kind,
        'stage': _STAGE_FOR_KIND[kind],
        'depends_on': dependencies,
        'context_scope': _CONTEXT_SCOPE[kind],
        'inputs': list(_JOB_INPUTS[kind]),
    }


def _validate_job(job, label='job'):
    if not isinstance(job, Mapping):
        raise ValueError(f'{label} must be a mapping')
    if set(job) != _JOB_KEYS:
        raise ValueError(
            f'{label} must contain exactly: ' + ', '.join(sorted(_JOB_KEYS)))
    job_id = _job_id_text(job['id'], 'job id')
    finding_id = job['finding_id']
    state_module.validate_finding_id(finding_id)
    kind = job['kind']
    if not isinstance(kind, str) or kind not in JOB_KINDS:
        raise ValueError('unknown job kind')
    if job['stage'] != _STAGE_FOR_KIND[kind]:
        raise ValueError('job stage does not match its kind')
    if job['context_scope'] != _CONTEXT_SCOPE[kind]:
        raise ValueError('job context scope does not match its kind')
    dependencies = _dependency_ids(job['depends_on'])
    if job_id in dependencies:
        raise ValueError('a job cannot depend on itself')
    inputs = job['inputs']
    if not isinstance(inputs, (list, tuple)):
        raise ValueError('job inputs must be a list')
    normalized_inputs = []
    for item in inputs:
        if not isinstance(item, str) or not item.strip():
            raise ValueError('job inputs must be non-blank strings')
        try:
            item.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('job inputs must be valid UTF-8 text') from None
        normalized_inputs.append(item)
    return {
        'id': job_id,
        'finding_id': finding_id,
        'kind': kind,
        'stage': _STAGE_FOR_KIND[kind],
        'depends_on': dependencies,
        'context_scope': _CONTEXT_SCOPE[kind],
        'inputs': normalized_inputs,
    }


def _normalize_jobs(jobs, label):
    if isinstance(jobs, (str, bytes, bytearray, Mapping)):
        raise ValueError(f'{label}s must be an iterable of job mappings')
    if jobs is None:
        jobs = ()
    try:
        items = list(jobs)
    except TypeError:
        raise ValueError(f'{label}s must be an iterable of job mappings') \
            from None
    normalized = []
    seen = set()
    for item in items:
        job = _validate_job(item, label)
        if job['id'] in seen:
            raise ValueError(f'duplicate {label} id: {job["id"]}')
        seen.add(job['id'])
        normalized.append(job)
    return normalized


def _completed_ids(completed):
    if completed is None:
        return set()
    if isinstance(completed, (str, bytes, bytearray, Mapping)):
        raise ValueError('completed must be an iterable of job ids')
    try:
        items = list(completed)
    except TypeError:
        raise ValueError('completed must be an iterable of job ids') from None
    return {_job_id_text(item, 'completed job id') for item in items}


def _validate_rotation(rotation):
    if isinstance(rotation, bool) or not isinstance(rotation, int) \
            or rotation < 0:
        raise ValueError('rotation must be a non-negative integer')
    return rotation


def select_jobs(candidates, running=(), *, completed=(), rotation=0,
                limits=None, platform_limits=None, global_limits=None):
    """Select fair, dependency-ready jobs under all effective caps."""
    effective = validate_limits(
        limits, platform_limits=platform_limits,
        global_limits=global_limits)
    rotation = _validate_rotation(rotation)
    completed_ids = _completed_ids(completed)
    running_jobs = _normalize_jobs(running, 'running job')
    running_ids = {job['id'] for job in running_jobs}
    if running_ids & completed_ids:
        raise ValueError('a job cannot be both running and completed')
    candidate_jobs = _normalize_jobs(candidates, 'candidate job')

    counts = {
        'agents': sum(job['kind'] in AGENT_JOB_KINDS
                      for job in running_jobs),
        'builds': sum(job['kind'] == 'build' for job in running_jobs),
        'tests': sum(job['kind'] == 'test' for job in running_jobs),
        'judges': sum(job['kind'] == 'judge' for job in running_jobs),
    }
    active_findings = {job['finding_id'] for job in running_jobs}

    finding_order = []
    groups = {}
    for job in candidate_jobs:
        finding_id = job['finding_id']
        if finding_id not in groups:
            groups[finding_id] = []
            finding_order.append(finding_id)
        if job['id'] in running_ids or job['id'] in completed_ids:
            continue
        if any(dependency not in completed_ids
               for dependency in job['depends_on']):
            continue
        groups[finding_id].append(job)

    def fits(job):
        finding_id = job['finding_id']
        kind = job['kind']
        if finding_id not in active_findings \
                and len(active_findings) + 1 \
                > effective['max_parallel_findings']:
            return False
        if kind in AGENT_JOB_KINDS \
                and counts['agents'] + 1 > effective['max_agents']:
            return False
        if kind == 'build' \
                and counts['builds'] + 1 \
                > effective['max_parallel_builds']:
            return False
        if kind == 'test' \
                and counts['tests'] + 1 > effective['max_parallel_tests']:
            return False
        if kind == 'judge' \
                and counts['judges'] + 1 > effective['max_parallel_judges']:
            return False
        return True

    def take(job):
        nonlocal counts
        active_findings.add(job['finding_id'])
        if job['kind'] in AGENT_JOB_KINDS:
            counts['agents'] += 1
        if job['kind'] == 'build':
            counts['builds'] += 1
        elif job['kind'] == 'test':
            counts['tests'] += 1
        elif job['kind'] == 'judge':
            counts['judges'] += 1

    selected = []
    selected_ids = set()
    if finding_order:
        start = rotation % len(finding_order)
        order = [finding_order[(start + offset) % len(finding_order)]
                 for offset in range(len(finding_order))]
        while True:
            progressed = False
            for finding_id in order:
                for job in groups[finding_id]:
                    if job['id'] in selected_ids:
                        continue
                    if not fits(job):
                        continue
                    selected.append(job)
                    selected_ids.add(job['id'])
                    take(job)
                    progressed = True
                    break
            if not progressed:
                break
        if selected:
            last_finding = selected[-1]['finding_id']
            rotation = (finding_order.index(last_finding) + 1) \
                % len(finding_order)
    return {
        'start': [dict(job, depends_on=list(job['depends_on']),
                       inputs=list(job['inputs'])) for job in selected],
        'rotation': rotation,
        'limits': dict(effective),
    }


def jobs_for_state(state, *, completed=()):
    """Return canonical ready job descriptors for a validated state."""
    completed_ids = _completed_ids(completed)
    ready = state_module.ready_actions(state)
    blocked_findings = set()
    for finding_id, finding in state['findings'].items():
        stages = finding['stages']
        if any(stages[stage]['status'] == 'BLOCKED'
               for stage in ('static', 'dynamic')):
            blocked_findings.add(finding_id)
    jobs = []
    for finding_id, stage in ready:
        if stage == 'static':
            candidate = [make_job(finding_id, 'static')]
        elif stage == 'dynamic':
            candidate = [make_job(finding_id, 'build'),
                         make_job(finding_id, 'test')]
        elif stage == 'judge':
            if finding_id in blocked_findings:
                continue
            candidate = [make_job(finding_id, 'judge')]
        elif stage == 'report':
            if finding_id in blocked_findings:
                continue
            candidate = [make_job(finding_id, 'report')]
        else:  # pragma: no cover - ready_actions only returns known stages
            raise ValueError('unknown stage in ready_actions')
        jobs.extend(job for job in candidate if job['id'] not in completed_ids)
    return jobs


def schedule(state, running=(), *, completed=(), rotation=0, limits=None,
             platform_limits=None, global_limits=None):
    """Plan startable jobs for a state, enforcing readiness, caps and fairness."""
    candidates = jobs_for_state(state, completed=completed)
    return select_jobs(
        candidates, running, completed=completed, rotation=rotation,
        limits=limits, platform_limits=platform_limits,
        global_limits=global_limits)


def single_agent_plan(finding_ids, *, stages=None):
    """Return the sequential, weaker-isolation plan for one degraded agent."""
    if isinstance(finding_ids, str):
        ids = [finding_ids]
    elif isinstance(finding_ids, (bytes, bytearray, Mapping)):
        raise ValueError('finding_ids must be finding identifiers')
    else:
        try:
            ids = list(finding_ids)
        except TypeError:
            raise ValueError(
                'finding_ids must be finding identifiers') from None
    if not ids:
        raise ValueError('at least one finding id is required')
    seen = set()
    for finding_id in ids:
        state_module.validate_finding_id(finding_id)
        if finding_id in seen:
            raise ValueError('duplicate finding id in single-agent plan')
        seen.add(finding_id)
    if stages is None:
        stage_order = list(state_module.STAGES)
    else:
        if isinstance(stages, (str, bytes, bytearray, Mapping)):
            raise ValueError('stages must be an iterable of stage names')
        try:
            requested = list(stages)
        except TypeError:
            raise ValueError('stages must be an iterable of stage names') \
                from None
        if not requested or len(set(requested)) != len(requested):
            raise ValueError('stages must be non-empty and distinct')
        for stage in requested:
            if not isinstance(stage, str) or stage not in state_module.STAGES:
                raise ValueError('unknown stage')
        stage_order = [stage for stage in state_module.STAGES
                       if stage in set(requested)]

    steps = []
    order = 0
    for finding_id in ids:
        for stage in stage_order:
            order += 1
            job_kind = 'test' if stage == 'dynamic' else stage
            steps.append({
                'order': order,
                'finding_id': finding_id,
                'stage': stage,
                'job_id': f'{finding_id}:{job_kind}',
                'reads': [item.format(id=finding_id)
                          for item in _SINGLE_AGENT_READS[stage]],
                'writes': [item.format(id=finding_id)
                           for item in _SINGLE_AGENT_WRITES[stage]],
            })
    return {
        'mode': 'SINGLE_AGENT',
        'independent_review': False,
        'context_isolation': SINGLE_AGENT_CONTEXT_ISOLATION,
        'warning': SINGLE_AGENT_WARNING,
        'steps': steps,
    }


def new_retry_ledger():
    """Return a fresh JSON-safe retry ledger with zero attempts."""
    return {
        'version': RETRY_LEDGER_VERSION,
        'kinds': {
            kind: {'attempts': 0, 'last_error': None, 'previous_error': None}
            for kind in RETRY_KINDS
        },
    }


def _normalize_ledger(ledger):
    if not isinstance(ledger, Mapping):
        raise ValueError('retry ledger must be a mapping')
    if set(ledger) != _LEDGER_KEYS:
        raise ValueError('retry ledger must contain exactly version and kinds')
    version = ledger['version']
    if isinstance(version, bool) or not isinstance(version, int) \
            or version != RETRY_LEDGER_VERSION:
        raise ValueError('unsupported retry ledger version')
    kinds = ledger['kinds']
    if not isinstance(kinds, Mapping) or set(kinds) != set(RETRY_KINDS):
        raise ValueError('retry ledger kinds do not match policy kinds')
    result = {}
    for kind in RETRY_KINDS:
        record = kinds[kind]
        if not isinstance(record, Mapping) or set(record) != _ATTEMPT_KEYS:
            raise ValueError('invalid retry ledger kind record')
        attempts = record['attempts']
        if isinstance(attempts, bool) or not isinstance(attempts, int) \
                or attempts < 0:
            raise ValueError('retry ledger attempts must be non-negative int')
        values = {'attempts': attempts}
        for key in ('last_error', 'previous_error'):
            value = record[key]
            if value is not None:
                if not isinstance(value, str):
                    raise ValueError('retry ledger error must be a string')
                try:
                    value.encode('utf-8')
                except UnicodeEncodeError:
                    raise ValueError(
                        'retry ledger error must be valid UTF-8') from None
            values[key] = value
        result[kind] = values
    return result


def _normalize_error(error):
    if error is None:
        return None
    if not isinstance(error, str):
        raise ValueError('error must be a string or None')
    try:
        error.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('error must be valid UTF-8 text') from None
    error = error.strip()
    return error or None


def retry_limit(kind, *, config=None):
    """Return the configured retry limit/round count through policy.py."""
    return policy.retry_limit(kind, config=config)


def retry_allowed(ledger, kind, error=None, *, new_evidence=False, config=None):
    """Ask whether another attempt/round may start after the ledger history."""
    records = _normalize_ledger(ledger)
    if not isinstance(kind, str) or kind not in RETRY_KINDS:
        raise ValueError('unknown retry kind')
    if type(new_evidence) is not bool:
        raise ValueError('new_evidence must be a boolean')
    current = _normalize_error(error)
    record = records[kind]
    if kind == _JUDGE_KIND:
        attempts = record['attempts']
    else:
        attempts = max(record['attempts'] - 1, 0)
    if current is not None:
        last_error, previous_error = current, record['last_error']
    else:
        last_error, previous_error = (
            record['last_error'], record['previous_error'])
    return policy.can_retry(
        kind, attempts, last_error=last_error,
        previous_error=previous_error, new_evidence=new_evidence,
        config=config)


def record_attempt(ledger, kind, error=None, *, new_evidence=False,
                   config=None):
    """Record one failed attempt/judge round and return ``(ledger, allowed)``.

    The input ledger is not mutated.  ``allowed`` reports whether another
    attempt or judge round is permitted after this recorded one.
    """
    records = _normalize_ledger(ledger)
    if not isinstance(kind, str) or kind not in RETRY_KINDS:
        raise ValueError('unknown retry kind')
    if type(new_evidence) is not bool:
        raise ValueError('new_evidence must be a boolean')
    current = _normalize_error(error)
    record = records[kind]
    if kind == _JUDGE_KIND:
        attempts = record['attempts'] + 1
    else:
        attempts = record['attempts']
    allowed = policy.can_retry(
        kind, attempts, last_error=current,
        previous_error=record['last_error'], new_evidence=new_evidence,
        config=config)
    updated = {
        'version': RETRY_LEDGER_VERSION,
        'kinds': {
            name: {
                'attempts': records[name]['attempts'],
                'last_error': records[name]['last_error'],
                'previous_error': records[name]['previous_error'],
            }
            for name in RETRY_KINDS
        },
    }
    updated['kinds'][kind] = {
        'attempts': record['attempts'] + 1,
        'last_error': current,
        'previous_error': record['last_error'],
    }
    return updated, bool(allowed)

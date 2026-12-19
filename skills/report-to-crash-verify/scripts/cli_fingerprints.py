"""Optional real-baseline fingerprints for CLI runs.

The CLI *never* invents a source revision or a build/environment digest: a run
created by ``rtc init`` starts with ``state.fingerprint`` set to ``None`` and
Task 4's evidence helpers keep working in that deliberately unbound mode.
This module adds an **optional** way for a caller in a git checkout to collect
a real baseline and bind it before any evidence is recorded.

``collect(context) -> dict | None``
    Return a complete, validated :func:`state.fingerprint` mapping built from
    run-local facts, or ``None`` when any input is unknown.  The required
    fields are:

    * ``input_report_digest``: the validated import record's ``import_digest``
      (not a hash of raw report text and never a fabricated revision);
    * ``source_revision``: the exact ``git rev-parse HEAD`` value of the
      project checkout;
    * ``working_tree_digest``: a digest over tracked changes and *relevant*
      untracked files below the source root, excluding only the resolved
      workspace root when it is inside the checkout.  A source directory
      that merely happens to be named ``.report-to-crash-verify`` is ordinary
      source and affects the digest;
    * ``build_config_digest``: a canonical record for the CLI's explicitly
      empty build configuration.  The offline CLI never builds or runs a
      target, so this is not a pretend compiler configuration;
    * ``environment_digest``: the validated ``environment.json`` snapshot;
    * ``skill_version`` / ``config_version``: the recorded metadata versions.

    A non-git directory, an unborn/unknown HEAD, a failed git invocation, a
    malformed environment record or a missing import record makes the whole
    result ``None``.  Unknown baselines are never reused.

``bind(context=None, *, project=None, ...) -> dict``
    Under the workspace lock, bind a collected baseline into a pristine,
    unbound run.  Refuses (no write) when the run already has a fingerprint or
    any recorded stage/evidence.  This is an explicit opt-in; ``resume`` and
    ``validate`` never fabricate or bind a fingerprint on their own.  The CLI
    exposes it as ``rtc fingerprint bind``.

``refresh(context=None, *, project=None, ...) -> dict``
    Re-collect the current baseline for a bound run.  When all inputs are
    known and differ, calls :func:`state.invalidate` so stale evidence moves
    to history and dependent stages become pending.  When the current baseline
    cannot be collected nothing is changed (conservative: unknown is not
    "different").  An unbound run is left unbound.

``refresh_in_place(context, state_doc) -> (dict, list)``
    Lock-holding core shared by :func:`refresh` and ``cli_reports.resume_run``.
    It mutates ``state_doc`` in memory and returns the refresh result plus
    rollback records for retracted verdict files.  The caller must save
    ``state_doc`` durably before treating the change as committed and must
    undo the retractions if saving fails; on an exception here the mapping and
    moved verdict files are already restored.

``show(context=None, *, project=None, ...) -> dict``
    Read-only report of the stored baseline, the freshly collected current
    baseline, ``fingerprint_mode`` (``bound``/``unbound``/``invalid``),
    ``matches`` and ``stale``.  Exposed as ``rtc fingerprint show``.

``rtc validate`` re-collects a bound baseline and reports
``STATE_BASELINE_STALE`` when it differs; ``rtc report`` refuses such a run.
``rtc resume`` refreshes under the workspace lock (via
:func:`refresh_in_place`) before adopting orphan artifacts, so an
old-baseline archive/verdict is never re-stamped under the new baseline.
Manifests and final verdict documents record the baseline pair
(``fingerprint_mode`` and ``fingerprint``) so adoption can require exact
equality.  Only the resolved workspace root is excluded from the working-tree
digest: a source path such as ``src/.report-to-crash-verify/x.c`` is source.
An unknown, unreadable or too-large changed file makes ``collect`` return
``None``; ``refresh`` then refuses to invalidate and leaves the state alone.

Nothing here executes a build, test, target or network operation; git is only
asked for local metadata / diff content.
"""

from __future__ import annotations

import copy
import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

import cli_intake
import cli_review
import run_store
import state
from rtc import CommandError

FINGERPRINT_HELPER_VERSION = 1
GIT_TIMEOUT_SECONDS = 20
_WORKSPACE_DIRNAME = '.report-to-crash-verify'


def _git(repository, *args):
    """Run one local git query; return stdout bytes or None on any failure."""
    git = shutil.which('git')
    if git is None:
        return None
    try:
        completed = subprocess.run(
            [git, '--no-optional-locks', '-C', str(repository), *args],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, timeout=GIT_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def _inside(path, parent):
    try:
        return Path(path).resolve(strict=False).is_relative_to(
            Path(parent).resolve(strict=False))
    except (OSError, RuntimeError):
        return False


def _excluded(relative, workspace_relative):
    """Whether a repo-relative path is below the resolved workspace root.

    Only the actual resolved workspace location is tool output.  A source
    directory that merely happens to be named ``.report-to-crash-verify`` is
    ordinary source and must affect the digest.
    """
    if workspace_relative is None:
        return False
    candidate = Path(relative)
    return candidate == workspace_relative or workspace_relative in candidate.parents


def _file_digest(path):
    """Return a known digest/absence marker, or ``None`` when unknown.

    ``'absent'`` is a known observation (for example a tracked deletion).
    Too-large, unreadable, special or otherwise unsupported entries are
    unknown: they return ``None`` so the caller can refuse to make a baseline
    from them instead of collapsing different contents into a sentinel.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return 'absent'
    except (OSError, ValueError):
        return None
    if stat.S_ISLNK(info.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            return None
        return state.digest_value({'kind': 'symlink', 'target': target})
    if stat.S_ISREG(info.st_mode):
        try:
            with open(path, 'rb') as handle:
                digest = hashlib.sha256()
                total = 0
                for block in iter(lambda: handle.read(1024 * 1024), b''):
                    total += len(block)
                    if total > 64 * 1024 * 1024:
                        return None
                    digest.update(block)
            return 'sha256:' + digest.hexdigest()
        except OSError:
            return None
    return None


def _working_tree_digest(source_root, workspace_root, repository):
    """Digest changed tracked paths plus relevant untracked files."""
    raw = _git(source_root, '-c', 'status.relativePaths=false',
               'status', '--porcelain=v1', '-z',
               '--untracked-files=all', '--', '.')
    if raw is None:
        return None
    try:
        repository_path = Path(repository).resolve(strict=True)
        workspace_path = Path(workspace_root).resolve(strict=False)
        workspace_relative = None
        if workspace_path.is_relative_to(repository_path):
            workspace_relative = workspace_path.relative_to(repository_path)
    except (OSError, RuntimeError, ValueError):
        return None

    tokens = raw.split(b'\0')
    entries = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if not token:
            continue
        if len(token) < 4 or token[2:3] != b' ':
            return None
        try:
            status_text = token[:2].decode('ascii')
            path_text = token[3:].decode('utf-8', errors='surrogateescape')
        except (UnicodeDecodeError, UnicodeEncodeError):
            return None
        paths = [path_text]
        if status_text[0] in 'RC' or status_text[1] in 'RC':
            if index >= len(tokens):
                return None
            second = tokens[index]
            index += 1
            if not second:
                return None
            try:
                paths.append(second.decode('utf-8', errors='surrogateescape'))
            except UnicodeDecodeError:
                return None
        kept = []
        for relative in paths:
            if _excluded(relative, workspace_relative):
                continue
            candidate = Path(repository_path) / relative
            content = _file_digest(candidate)
            if content is None:
                # Unknown content can never be used as a stable baseline.
                return None
            kept.append({
                'path': relative,
                'status': status_text,
                'content': content,
            })
        if kept:
            entries.append(kept)
    entries.sort(key=lambda item: (item[0]['path'], item[0]['status']))
    return state.digest_value({
        'kind': 'report-to-crash-verify/working-tree',
        'version': FINGERPRINT_HELPER_VERSION,
        'entries': entries,
    })


def _collect(context):
    """Implementation of :func:`collect` for an already-located run."""
    try:
        if context.get('state', {}).get('version') != state.STATE_VERSION:
            return None
        run_dir = Path(context['run_dir'])
        record = cli_intake.load_import_record(run_dir)
        if record is None:
            return None
        metadata = context['metadata']
        skill_version = metadata['versions'].get('skill')
        config_version = metadata['versions'].get('config')
        if not isinstance(skill_version, str) or not skill_version.strip():
            return None
        if isinstance(config_version, bool):
            return None
        if isinstance(config_version, int):
            config_label = f'config-v{config_version}'
        elif isinstance(config_version, str) and config_version.strip():
            config_label = config_version
        else:
            return None
        environment = run_store.read_managed_json(
            run_dir / 'environment.json')
        if environment is None:
            return None
        environment_digest = state.digest_value({
            'kind': 'report-to-crash-verify/environment',
            'version': FINGERPRINT_HELPER_VERSION,
            'environment': environment,
        })
        top = _git(context['source_root'], 'rev-parse',
                   '--show-toplevel')
        if top is None:
            return None
        try:
            repository = top.decode('utf-8').strip()
        except UnicodeDecodeError:
            return None
        if not repository:
            return None
        head = _git(context['source_root'], 'rev-parse', '--verify', 'HEAD')
        if head is None:
            return None
        try:
            revision = head.decode('ascii').strip()
        except UnicodeDecodeError:
            return None
        if not revision:
            return None
        working = _working_tree_digest(
            context['source_root'], context['workspace_root'], repository)
        if working is None:
            return None
        build_config_digest = state.digest_value({
            'kind': 'report-to-crash-verify/no-build-configuration',
            'version': FINGERPRINT_HELPER_VERSION,
        })
        return state.fingerprint(
            input_report_digest=record['import_digest'],
            source_revision=revision,
            working_tree_digest=working,
            build_config_digest=build_config_digest,
            environment_digest=environment_digest,
            skill_version=skill_version,
            config_version=config_label)
    except (CommandError, OSError, ValueError, TypeError, KeyError):
        return None


def collect(context):
    """Return a complete validated fingerprint for a located run, or ``None``.

    ``context`` is the mapping returned by :func:`run_store.locate_run`.
    This helper is read-only and never guesses a missing baseline.
    """
    return _collect(context)


def collect_cli_fingerprint(project=None, output=None, run_id=None, *,
                            cwd=None, environ=None):
    """Locate a run and return :func:`collect` for it (read-only)."""
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    return collect(context)


def _pristine(state_doc):
    for finding in state_doc['findings'].values():
        for stage in finding['stages'].values():
            if (stage.get('status') != 'PENDING'
                    or stage.get('evidence') is not None
                    or stage.get('evidence_version') != 0
                    or stage.get('history')):
                return False
    return True


def bind(context=None, *, project=None, output=None, run_id=None, cwd=None,
         environ=None):
    """Bind a collected real baseline into a pristine, unbound run.

    Returns ``{'run_id', 'bound', 'changed', 'fingerprint', 'reason'}``.  A
    run that already has a fingerprint is reported unchanged; a run with
    recorded stage evidence is refused (no write).  Unknown baselines leave
    the run unbound.
    """
    if context is None:
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=context['project_root'], output=str(workspace),
            run_id=context['run_id'], cwd=cwd, environ=environ)
        state_doc = context['state']
        current = state_doc.get('fingerprint')
        if current is not None:
            return {'run_id': context['run_id'], 'bound': True, 'changed': False,
                    'fingerprint': current,
                    'reason': 'run is already bound'}
        if not _pristine(state_doc):
            return {'run_id': context['run_id'], 'bound': False, 'changed': False,
                    'fingerprint': None,
                    'reason': 'run already has recorded stages'}
        value = collect(context)
        if value is None:
            return {'run_id': context['run_id'], 'bound': False, 'changed': False,
                    'fingerprint': None,
                    'reason': 'baseline inputs are unknown'}
        state_doc['fingerprint'] = value
        try:
            state.validate_state(state_doc)
            state.save(context['state_path'], state_doc)
        except BaseException:
            state_doc['fingerprint'] = None
            raise
        return {'run_id': context['run_id'], 'bound': True, 'changed': True,
                'fingerprint': copy.deepcopy(value),
                'reason': 'baseline bound'}


def show(context=None, *, project=None, output=None, run_id=None, cwd=None,
         environ=None):
    """Return the stored baseline and the freshly collected current one.

    Read-only: no state or workspace file is written.  ``fingerprint_mode``
    is ``bound`` (valid stored fingerprint), ``unbound`` (None) or
    ``invalid``.  ``matches`` is true only for a bound run whose re-collected
    current fingerprint equals the stored one; ``stale`` is true only when a
    bound run has a known current fingerprint that differs.
    """
    if context is None:
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
    state_doc = context['state']
    raw = state_doc.get('fingerprint')
    if raw is None:
        mode, stored = 'unbound', None
    else:
        try:
            stored = state.validate_fingerprint(raw)
            mode = 'bound'
        except (ValueError, TypeError, KeyError):
            stored = copy.deepcopy(raw)
            mode = 'invalid'
    current = collect(context)
    return {
        'run_id': context['run_id'],
        'fingerprint_mode': mode,
        'bound': mode == 'bound',
        'fingerprint': copy.deepcopy(stored),
        'current': copy.deepcopy(current),
        'matches': (mode == 'bound' and current is not None
                    and current == stored),
        'stale': (mode == 'bound' and current is not None
                  and current != stored),
    }


def refresh_in_place(context, state_doc):
    """Refresh ``state_doc`` in memory for a caller that holds the lock.

    Returns ``(result, retraction_undos)``.  The caller must save the state
    durably and only then consider the change committed.  On an exception
    raised here the supplied mapping is restored and any verdict files this
    call moved are put back.
    """
    previous = state_doc.get('fingerprint')
    if previous is None:
        return ({'run_id': context['run_id'], 'bound': False,
                 'changed': False, 'fingerprint': None, 'previous': None,
                 'reason': 'run is unbound'}, [])
    value = collect({**context, 'state': state_doc})
    if value is None:
        return ({'run_id': context['run_id'], 'bound': True,
                 'changed': False, 'fingerprint': previous,
                 'previous': previous,
                 'reason': 'current baseline inputs are unknown'}, [])
    if value == previous:
        return ({'run_id': context['run_id'], 'bound': True,
                 'changed': False, 'fingerprint': previous,
                 'previous': previous, 'reason': 'baseline is current'}, [])
    before = copy.deepcopy(state_doc)
    undos = []
    try:
        state.invalidate(state_doc, previous, value)
        # Invalidation resets judge/report stages but, like any low-level
        # state helper, leaves an old verdict body on disk until a pending
        # resolution or evidence archive moves it.  Retract it now so the
        # stale CONFIRMED body cannot survive a baseline change.
        run_dir = Path(context['run_dir'])
        for finding_id, finding in state_doc['findings'].items():
            judge = finding['stages']['judge']
            if judge.get('status') == 'COMPLETED':
                continue
            undo = cli_review._retract_verdict(
                run_dir, finding_id, state_doc=state_doc, force=True)
            if undo is not None:
                undos.append(undo)
        state.validate_state(state_doc)
    except BaseException:
        for undo in reversed(undos):
            cli_review._undo_retraction(undo)
        state_doc.clear()
        state_doc.update(before)
        raise
    return ({'run_id': context['run_id'], 'bound': True, 'changed': True,
             'fingerprint': copy.deepcopy(value), 'previous': previous,
             'reason': 'baseline changed'}, undos)


def refresh(context=None, *, project=None, output=None, run_id=None, cwd=None,
            environ=None):
    """Re-collect and (when known to differ) invalidate a bound baseline.

    Returns ``{'run_id', 'bound', 'changed', 'fingerprint', 'previous',
    'reason'}``.
    Unknown current inputs leave the state untouched.  An unbound run stays
    unbound; ``bind`` is the explicit opt-in for that transition.
    """
    if context is None:
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=context['project_root'], output=str(workspace),
            run_id=context['run_id'], cwd=cwd, environ=environ)
        state_doc = context['state']
        state_path = Path(context['state_path'])
        before = copy.deepcopy(state_doc)
        try:
            old_state_bytes = state_path.read_bytes()
        except OSError:
            old_state_bytes = None
        undos = []
        try:
            result, undos = refresh_in_place(context, state_doc)
            if result['changed']:
                state.validate_state(state_doc)
                state.save(state_path, state_doc)
        except BaseException:
            for undo in reversed(undos):
                cli_review._undo_retraction(undo)
            state_doc.clear()
            state_doc.update(before)
            if old_state_bytes is not None:
                try:
                    if state_path.read_bytes() != old_state_bytes:
                        state.save(state_path, before)
                except (OSError, ValueError):
                    pass
            raise
        return result


__all__ = [
    'collect', 'collect_cli_fingerprint', 'show', 'bind', 'refresh',
    'refresh_in_place',
]

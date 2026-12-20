"""Deterministic read-only source snapshots for v0.3 engineering runs.

This module is offline data handling only: it never starts a process, imports
a container/Docker client, uses the network or consults a wall clock.  It
freezes *allowed project files* by canonical project-relative path, file type,
executable permission bits and SHA-256 content digest, and can materialise
that manifest as a new read-only artifact below a caller-chosen directory
(``<run>/execution/snapshots/<id>/`` in later controller tasks).

What is allowed
---------------
The actual resolved tool workspace root (``workspace_root``; by default the
resolved project-local ``.report-to-crash-verify`` directory) is the only path
excluded by name convention.  Resolving the default too means a symlink at that
location is never silently skipped while its target is scanned as source.  A
source directory that merely happens to be called
``.report-to-crash-verify`` deeper in the project is ordinary source, as is a
sibling sharing a prefix with a custom workspace root.  Callers may also pass
``exclude_paths`` for explicitly unauthorized project material and/or
``include_paths`` as an allowlist of canonical project-relative file/dir
prefixes; unauthorized paths are not inspected at all.

Rejected inputs (fail closed, no partial manifest/digest)
---------------------------------------------------------
* a special file (FIFO, socket, device) or an unsupported directory symlink;
* any symlink escaping the project, pointing into excluded/workspace material,
  dangling, absolute, or not resolving to an allowed regular file;
* unreadable files/directories;
* files/counts exceeding ``max_file_bytes``/``max_total_bytes``/``max_files``;
* files or directories changing while they are read, or replaced under their
  path (identity, size, mode, mtime and ctime are compared before/after the
  read using descriptor-relative ``O_NOFOLLOW`` opens).

An input whose content/digest cannot be established never produces a
manifest or a placeholder digest, so it can never be cached or reused.

Public API
----------
``SnapshotError(ValueError)``
    Stable ``code`` and short fixed message; raw paths/parser details are
    never embedded.  Codes: ``SNAPSHOT_INVALID`` (arguments/manifest shape),
    ``SNAPSHOT_UNSAFE`` (link/special/unsafe path), ``SNAPSHOT_UNREADABLE``,
    ``SNAPSHOT_TOO_LARGE``, ``SNAPSHOT_UNSTABLE`` (changed during read),
    ``SNAPSHOT_CHANGED`` (project differs from a recorded snapshot),
    ``SNAPSHOT_CONFLICT`` (destination already exists) and
    ``SNAPSHOT_TAMPERED`` (artifact verification failed).
``create_snapshot(project_root, *, workspace_root=None, exclude_paths=(),
include_paths=None, max_file_bytes=MAX_FILE_BYTES,
max_total_bytes=MAX_TOTAL_BYTES, max_files=MAX_FILES) -> dict``
    Scan and read allowed project files, returning a canonical plain-data
    manifest::

        {"schema_version": 1, "kind": "rtc-source-snapshot",
         "source_sha256": "sha256:<64 hex>",
         "entries": [
           {"path": "src/main.c", "type": "regular", "exec_bits": 0,
            "size": 22, "digest": "sha256:<64 hex>"},
           {"path": "include/alias.h", "type": "symlink",
            "target": "real.h", "digest": "sha256:<64 hex>"}
         ]}

    Entries are sorted by path.  ``exec_bits`` is ``st_mode & 0o111`` for
    regular files (other permission bits are deliberately normalized away);
    a symlink's ``digest`` is SHA-256 over its UTF-8 target text.  The
    manifest digest uses :func:`execution_plan._canonical_bytes` (Task 1's
    canonical JSON) over ``schema_version/kind/entries`` and never includes
    timestamps, absolute paths or the workspace location.
``validate_snapshot(value) -> dict``
    Closed, duplicate-key-free structural validation and canonical copy.
    Rejects unknown/missing fields, non-canonical or duplicate paths,
    malformed digests and a ``source_sha256`` that does not match its entries
    (including ``unbound``/missing/forged values).
``snapshot_digest(snapshot) -> str``
    Validated ``source_sha256``.
``source_digest(snapshot) -> str | None``
    The verified digest when the complete snapshot is valid, otherwise
    ``None``.  Callers must treat ``None`` as "do not cache/reuse".
``persist_snapshot(project_root, snapshot, destination, *, workspace_root=None,
exclude_paths=(), include_paths=None, limits...) -> dict``
    Re-scan the project, require it to still equal ``snapshot``, then publish
    a new read-only artifact atomically (staging in the destination's parent,
    no-clobber): regular files are ``0444 | exec_bits``, directories and the
    manifest are ``0555``/``0444``, and safe relative file symlinks are
    recreated.  An existing destination is never replaced.  The canonical
    manifest is stored under the hidden internal name
    ``SNAPSHOT_MANIFEST_NAME`` (``.rtc-snapshot-manifest.json``) so a project's
    own root-level ``snapshot.json`` remains ordinary source; the internal
    name is reserved and rejected in project source.  A manifest larger than
    ``MANIFEST_LIMIT_BYTES`` is rejected with ``SNAPSHOT_TOO_LARGE`` before
    anything is published.  On any error, including failures after the atomic
    rename while syncing or verifying, the staging directory or newly
    published target is removed and no target appears.
``verify_snapshot(artifact_dir, *, expected_source_sha256=None) -> dict``
    Re-read the artifact without following links, verify the canonical
    manifest, exact entry set/order/types/digests, read-only modes and that
    every symlink stays inside the artifact and targets an included regular
    file.  The artifact root and every entry must be owned by the verifying
    effective user and the root must be exactly mode ``0555``.  Returns the
    validated manifest or raises ``SNAPSHOT_TAMPERED``.
``load_snapshot(artifact_dir) -> dict``
    Read and structurally validate just the canonical read-only manifest.
``verify_project_unchanged(project_root, snapshot, *, workspace_root=None,
exclude_paths=(), include_paths=None, limits...) -> dict``
    Re-create the snapshot and require exact equality; otherwise raises
    ``SNAPSHOT_CHANGED``.  Workspace-only changes are ignored by design.
``verify_unchanged`` is an alias of :func:`verify_project_unchanged`.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

import execution_plan as _execution_plan
import state as _state


SNAPSHOT_SCHEMA_VERSION = 1
SNAPSHOT_KIND = 'rtc-source-snapshot'
SNAPSHOT_MANIFEST_NAME = '.rtc-snapshot-manifest.json'
DEFAULT_WORKSPACE_DIRNAME = '.report-to-crash-verify'
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILES = 100_000
MANIFEST_LIMIT_BYTES = 4 * 1024 * 1024
_READ_CHUNK_SIZE = 1024 * 1024
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_REGULAR_KEYS = frozenset({'path', 'type', 'exec_bits', 'size', 'digest'})
_SYMLINK_KEYS = frozenset({'path', 'type', 'target', 'digest'})
_MANIFEST_KEYS = frozenset({
    'schema_version', 'kind', 'source_sha256', 'entries',
})
_EXEC_MASK = 0o111
_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)


class SnapshotError(ValueError):
    """Stable snapshot failure with a short, caller-safe message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]+', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid SnapshotError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _invalid(message):
    return SnapshotError('SNAPSHOT_INVALID', message)


def _unsafe(message):
    return SnapshotError('SNAPSHOT_UNSAFE', message)


def _unreadable(message):
    return SnapshotError('SNAPSHOT_UNREADABLE', message)


def _too_large(message):
    return SnapshotError('SNAPSHOT_TOO_LARGE', message)


def _unstable(message):
    return SnapshotError('SNAPSHOT_UNSTABLE', message)


def _tampered(message):
    return SnapshotError('SNAPSHOT_TAMPERED', message)


def _json_safe_copy(value):
    try:
        return _execution_plan._json_safe_copy(value)
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise _invalid('snapshot data is not JSON-safe') from None


def _canonical_bytes(value):
    try:
        return _execution_plan._canonical_bytes(value)
    except Exception:
        raise _invalid('snapshot data cannot be canonicalized') from None


def _digest(value):
    return 'sha256:' + hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _sha256(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def _symlink_digest(target):
    try:
        raw = target.encode('utf-8')
    except (UnicodeError, AttributeError):
        raise _invalid('symlink target is not valid UTF-8') from None
    return _sha256(raw)


def _strict_json(raw):
    try:
        return _execution_plan._strict_json(raw)
    except Exception:
        raise _tampered('snapshot manifest is malformed') from None


def _proper_relative_parts(value, *, message='path is invalid'):
    if not isinstance(value, str) or not value or value != value.strip():
        raise _invalid(message)
    try:
        parts = _state.relative_parts(value)
    except (ValueError, TypeError, UnicodeError):
        raise _invalid(message) from None
    if not parts or '/'.join(parts) != value:
        raise _invalid(message)
    return tuple(parts)


def _prefix_list(value, label, *, allow_none=False):
    if value is None and allow_none:
        return None
    if isinstance(value, (str, bytes, bytearray)) or value is None:
        raise _invalid(label + ' must be an array of project-relative paths')
    try:
        items = list(value)
    except TypeError:
        raise _invalid(label + ' must be an array of project-relative paths') from None
    prefixes = []
    seen = set()
    for item in items:
        parts = _proper_relative_parts(item, message=label + ' contains an invalid path')
        if parts not in seen:
            seen.add(parts)
            prefixes.append(parts)
    return tuple(prefixes)


def _under(parts, prefix):
    return len(parts) >= len(prefix) and parts[:len(prefix)] == prefix


def _limit(value, label):
    if type(value) is not int or value < 1:
        raise _invalid(label + ' must be a positive integer')
    return value


def _source_digest_from_entries(entries):
    return _digest({
        'schema_version': SNAPSHOT_SCHEMA_VERSION,
        'kind': SNAPSHOT_KIND,
        'entries': entries,
    })


def validate_snapshot(value):
    """Validate a snapshot manifest; return a fresh canonical copy."""
    if not isinstance(value, Mapping):
        raise _invalid('snapshot manifest must be an object')
    raw = _json_safe_copy(value)
    if set(raw) != _MANIFEST_KEYS:
        raise _invalid('snapshot manifest has missing or unknown fields')
    schema = raw['schema_version']
    if type(schema) is not int or schema != SNAPSHOT_SCHEMA_VERSION:
        raise _invalid('unsupported snapshot schema_version')
    if raw['kind'] != SNAPSHOT_KIND:
        raise _invalid('snapshot kind is invalid')
    source = raw['source_sha256']
    if not isinstance(source, str) or _DIGEST_RE.fullmatch(source) is None:
        raise _invalid('source_sha256 must be a known sha256 digest')
    entries_raw = raw['entries']
    if not isinstance(entries_raw, list):
        raise _invalid('snapshot entries must be an array')
    entries = []
    previous = None
    seen = set()
    for item in entries_raw:
        if not isinstance(item, Mapping):
            raise _invalid('snapshot entry must be an object')
        kind = item.get('type')
        if kind == 'regular':
            if set(item) != _REGULAR_KEYS:
                raise _invalid('regular snapshot entry has missing or unknown fields')
        elif kind == 'symlink':
            if set(item) != _SYMLINK_KEYS:
                raise _invalid('symlink snapshot entry has missing or unknown fields')
        else:
            raise _invalid('snapshot entry type is unsupported')
        path = item['path']
        path_parts = _proper_relative_parts(
            path, message='snapshot entry path is invalid')
        if path_parts[0] == SNAPSHOT_MANIFEST_NAME:
            raise _invalid('snapshot entry path uses a reserved internal name')
        if path in seen:
            raise _invalid('snapshot entry paths must be unique')
        if previous is not None and path <= previous:
            raise _invalid('snapshot entries must be sorted by path')
        previous = path
        seen.add(path)
        digest = item['digest']
        if not isinstance(digest, str) or _DIGEST_RE.fullmatch(digest) is None:
            raise _invalid('snapshot entry digest must be a sha256 digest')
        if kind == 'regular':
            exec_bits = item['exec_bits']
            if (type(exec_bits) is not int or exec_bits < 0
                    or exec_bits & ~_EXEC_MASK):
                raise _invalid('snapshot exec_bits is invalid')
            size = item['size']
            if type(size) is not int or size < 0:
                raise _invalid('snapshot entry size is invalid')
            entries.append({
                'path': path, 'type': 'regular', 'exec_bits': exec_bits,
                'size': size, 'digest': digest,
            })
        else:
            target = item['target']
            if (not isinstance(target, str) or not target or '\x00' in target
                    or target.startswith('/') or '\\' in target):
                raise _invalid('snapshot symlink target is invalid')
            joined = posixpath.normpath(
                posixpath.join(posixpath.dirname(path), target))
            if joined == '..' or joined.startswith('../') or joined.startswith('/'):
                raise _invalid('snapshot symlink target escapes the project')
            if digest != _symlink_digest(target):
                raise _invalid('snapshot symlink digest does not match its target')
            entries.append({
                'path': path, 'type': 'symlink', 'target': target,
                'digest': digest,
            })
    expected = _source_digest_from_entries(entries)
    if source != expected:
        raise _invalid('snapshot source digest does not match its entries')
    return _json_safe_copy({
        'schema_version': SNAPSHOT_SCHEMA_VERSION,
        'kind': SNAPSHOT_KIND,
        'source_sha256': source,
        'entries': entries,
    })


def snapshot_digest(snapshot):
    """Return the verified canonical source digest of a valid snapshot."""
    return validate_snapshot(snapshot)['source_sha256']


def source_digest(snapshot):
    """Return the verified digest, or ``None`` when unknown/invalid."""
    try:
        return snapshot_digest(snapshot)
    except (SnapshotError, TypeError, ValueError, RecursionError, OverflowError):
        return None


def _resolve_project(project_root):
    try:
        root = Path(project_root).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise _invalid('project root is not an accessible directory') from None
    try:
        if not root.is_dir():
            raise _invalid('project root is not an accessible directory')
    except OSError:
        raise _invalid('project root is not an accessible directory') from None
    return root


def _workspace_prefix(root, workspace_root):
    try:
        if workspace_root is None:
            workspace = (root / DEFAULT_WORKSPACE_DIRNAME).resolve(strict=False)
        else:
            workspace = Path(workspace_root).resolve(strict=False)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise _invalid('workspace root is invalid') from None
    if workspace == root or root.is_relative_to(workspace):
        raise _invalid('workspace root must not equal or contain the project root')
    if workspace.is_relative_to(root):
        parts = tuple(part for part in workspace.relative_to(root).parts
                      if part not in ('', '.'))
        if not parts:
            raise _invalid('workspace root is invalid')
        return parts
    return None


def _check_options(project_root, workspace_root, exclude_paths, include_paths,
                   max_file_bytes, max_total_bytes, max_files):
    root = _resolve_project(project_root)
    workspace = _workspace_prefix(root, workspace_root)
    excludes = _prefix_list(exclude_paths, 'exclude_paths')
    includes = _prefix_list(include_paths, 'include_paths', allow_none=True)
    _limit(max_file_bytes, 'max_file_bytes')
    _limit(max_total_bytes, 'max_total_bytes')
    _limit(max_files, 'max_files')
    return root, workspace, excludes, includes


class _ScanState:
    def __init__(self, *, root, workspace, excludes, includes, max_file_bytes,
                 max_total_bytes, max_files, stage_dir=None):
        self.root = root
        self.workspace = workspace
        self.excludes = excludes
        self.includes = includes
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_files = max_files
        self.stage_dir = stage_dir
        self.entries = []
        self.total_bytes = 0


def _path_excluded(parts, ctx):
    if ctx.workspace is not None and _under(parts, ctx.workspace):
        return True
    return any(_under(parts, prefix) for prefix in ctx.excludes)


def _include_mode(parts, ctx):
    """Return ``full``, ``ancestor`` or ``skip`` for a traversal path."""
    if ctx.includes is None:
        return 'full'
    if any(_under(parts, prefix) for prefix in ctx.includes):
        return 'full'
    if any(_under(prefix, parts) for prefix in ctx.includes):
        return 'ancestor'
    return 'skip'


def _target_allowed(target_parts, ctx):
    if _path_excluded(target_parts, ctx):
        return False
    if ctx.includes is not None and not any(
            _under(target_parts, prefix) for prefix in ctx.includes):
        return False
    return True


def _open_dir_at(parent_fd, name):
    try:
        return os.open(name, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC,
                       dir_fd=parent_fd)
    except PermissionError:
        raise _unreadable('project directory is not readable') from None
    except FileNotFoundError:
        raise _unstable('project entry disappeared during traversal') from None
    except NotADirectoryError:
        raise _unstable('project directory changed during traversal') from None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise _unreadable('project directory is not readable') from None
        raise _unstable('project directory changed during traversal') from None


def _dir_listing(dir_fd):
    try:
        names = os.listdir(dir_fd)
    except PermissionError:
        raise _unreadable('project directory is not readable') from None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise _unreadable('project directory is not readable') from None
        raise _unstable('project directory changed during traversal') from None
    for name in names:
        try:
            name.encode('utf-8')
        except UnicodeEncodeError:
            raise _unsafe('project contains a non-UTF-8 path name') from None
    return sorted(names)


def _lstat_at(parent_fd, name, display):
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise _unstable('project entry changed during traversal') from None
    except PermissionError:
        raise _unreadable('project entry is not accessible') from None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise _unreadable('project entry is not accessible') from None
        raise _unstable('project entry changed during traversal') from None


def _same_file_identity(before, after):
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns',
              'st_ctime_ns')
    return all(getattr(before, field) == getattr(after, field)
               for field in fields)


def _read_regular_at(parent_fd, name, info, display_parts, ctx, rel,
                     stage_target=None):
    try:
        descriptor = os.open(
            name, os.O_RDONLY | _NOFOLLOW | _CLOEXEC, dir_fd=parent_fd)
    except PermissionError:
        raise _unreadable('project file is not readable') from None
    except FileNotFoundError:
        raise _unstable('project file disappeared during read') from None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise _unreadable('project file is not readable') from None
        if exc.errno == errno.ELOOP:
            raise _unstable('project file type changed during read') from None
        raise _unstable('project file changed during read') from None
    stage_handle = None
    active_exception = None
    try:
        try:
            before = os.fstat(descriptor)
        except OSError:
            raise _unreadable('project file is not readable') from None
        if (not stat.S_ISREG(before.st_mode)
                or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)):
            raise _unstable('project file changed before read')
        if before.st_size < 0 or before.st_size > ctx.max_file_bytes:
            raise _too_large('project file exceeds the size limit')
        remaining = ctx.max_total_bytes - ctx.total_bytes
        if before.st_size > remaining:
            raise _too_large('project files exceed the total size limit')
        if stage_target is not None:
            try:
                stage_handle = open(stage_target, 'wb')
            except OSError:
                raise _unreadable('snapshot staging file cannot be written') from None
        digest = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = os.read(descriptor, _READ_CHUNK_SIZE)
            except PermissionError:
                raise _unreadable('project file is not readable') from None
            except OSError:
                raise _unstable('project file changed during read') from None
            if not chunk:
                break
            total += len(chunk)
            if total > ctx.max_file_bytes or total > remaining:
                raise _too_large('project file exceeds the size limit')
            digest.update(chunk)
            if stage_handle is not None:
                try:
                    stage_handle.write(chunk)
                except OSError:
                    raise _unreadable('snapshot staging file cannot be written') from None
        if total != before.st_size:
            raise _unstable('project file size changed during read')
        try:
            after = os.fstat(descriptor)
        except OSError:
            raise _unstable('project file changed during read') from None
        if (not _same_file_identity(before, after)
                or total != after.st_size
                or not stat.S_ISREG(after.st_mode)):
            raise _unstable('project file changed during read')
    except BaseException as exc:
        active_exception = exc
        raise
    finally:
        finalize_error = None
        if stage_handle is not None:
            try:
                stage_handle.flush()
                os.fsync(stage_handle.fileno())
            except OSError:
                finalize_error = _unreadable(
                    'snapshot staging file cannot be written')
            try:
                stage_handle.close()
            except OSError:
                if finalize_error is None:
                    finalize_error = _unreadable(
                        'snapshot staging file cannot be written')
        try:
            os.close(descriptor)
        except OSError:
            pass
        if finalize_error is not None and active_exception is None:
            raise finalize_error
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise _unstable('project file was replaced during read') from None
    except OSError:
        raise _unstable('project file changed during read') from None
    if (not _same_file_identity(after, current)
            or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)):
        raise _unstable('project file was replaced during read')
    return {
        'path': rel,
        'type': 'regular',
        'exec_bits': stat.S_IMODE(after.st_mode) & _EXEC_MASK,
        'size': total,
        'digest': 'sha256:' + digest.hexdigest(),
    }


def _resolve_symlink_target(root, link_parts, target, ctx):
    if (not isinstance(target, str) or not target or '\x00' in target
            or target.startswith('/') or '\\' in target):
        raise _unsafe('project symlink target is unsafe')
    try:
        target.encode('utf-8')
    except UnicodeEncodeError:
        raise _unsafe('project symlink target is unsafe') from None
    candidate = root.joinpath(*link_parts)
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise _unsafe('project symlink does not resolve inside allowed files') from None
    if not resolved.is_relative_to(root):
        raise _unsafe('project symlink escapes the project root')
    resolved_parts = resolved.relative_to(root).parts
    if not _target_allowed(resolved_parts, ctx):
        raise _unsafe('project symlink points to excluded material')
    try:
        target_info = os.stat(resolved)
    except OSError:
        raise _unsafe('project symlink target is unavailable') from None
    if not stat.S_ISREG(target_info.st_mode):
        raise _unsafe('project symlink must resolve to an allowed regular file')


def _scan_directory(dir_fd, prefix_parts, ctx):
    try:
        before = os.fstat(dir_fd)
    except OSError:
        raise _unreadable('project directory is not readable') from None
    if not stat.S_ISDIR(before.st_mode):
        raise _unsafe('project directory entry is not a directory')
    for name in _dir_listing(dir_fd):
        parts = prefix_parts + (name,)
        rel = '/'.join(parts)
        _proper_relative_parts(rel, message='project contains an unsupported path')
        if _path_excluded(parts, ctx):
            continue
        mode = _include_mode(parts, ctx)
        if mode == 'skip':
            continue
        if not prefix_parts and name == SNAPSHOT_MANIFEST_NAME:
            raise _unsafe('project contains a reserved snapshot metadata name')
        info = _lstat_at(dir_fd, name, rel)
        file_mode = info.st_mode
        if stat.S_ISDIR(file_mode):
            child_fd = _open_dir_at(dir_fd, name)
            try:
                if ctx.stage_dir is not None:
                    stage_child = ctx.stage_dir.joinpath(*parts)
                    try:
                        stage_child.mkdir(mode=0o700, exist_ok=True)
                    except OSError:
                        raise _unreadable('snapshot staging directory cannot be created') from None
                _scan_directory(child_fd, parts, ctx)
            finally:
                os.close(child_fd)
        elif stat.S_ISLNK(file_mode):
            if mode != 'full':
                continue
            try:
                target = os.readlink(name, dir_fd=dir_fd)
            except OSError:
                raise _unstable('project symlink changed during traversal') from None
            _resolve_symlink_target(ctx.root, parts, target, ctx)
            if len(ctx.entries) >= ctx.max_files:
                raise _too_large('project file count exceeds the limit')
            if ctx.stage_dir is not None:
                stage_link = ctx.stage_dir.joinpath(*parts)
                try:
                    stage_link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    os.symlink(target, stage_link)
                except OSError:
                    raise _unreadable('snapshot staging link cannot be created') from None
            ctx.entries.append({
                'path': rel, 'type': 'symlink', 'target': target,
                'digest': _symlink_digest(target),
            })
        elif stat.S_ISREG(file_mode):
            if mode != 'full':
                continue
            if len(ctx.entries) >= ctx.max_files:
                raise _too_large('project file count exceeds the limit')
            if info.st_size < 0 or info.st_size > ctx.max_file_bytes:
                raise _too_large('project file exceeds the size limit')
            if ctx.total_bytes + info.st_size > ctx.max_total_bytes:
                raise _too_large('project files exceed the total size limit')
            stage_target = None
            if ctx.stage_dir is not None:
                stage_target = ctx.stage_dir.joinpath(*parts)
                try:
                    stage_target.parent.mkdir(mode=0o700, parents=True,
                                              exist_ok=True)
                except OSError:
                    raise _unreadable('snapshot staging directory cannot be created') from None
            entry = _read_regular_at(dir_fd, name, info, parts, ctx, rel,
                                     stage_target)
            ctx.entries.append(entry)
            ctx.total_bytes += entry['size']
        else:
            raise _unsafe('project contains a special file')
    try:
        after = os.fstat(dir_fd)
    except OSError:
        raise _unstable('project directory changed during traversal') from None
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise _unstable('project directory changed during traversal')
    if (before.st_mtime_ns, before.st_ctime_ns) != (after.st_mtime_ns,
                                                    after.st_ctime_ns):
        raise _unstable('project directory changed during traversal')


def _collect(project_root, workspace_root, exclude_paths, include_paths,
             max_file_bytes, max_total_bytes, max_files, *, stage_dir=None):
    root, workspace, excludes, includes = _check_options(
        project_root, workspace_root, exclude_paths, include_paths,
        max_file_bytes, max_total_bytes, max_files)
    ctx = _ScanState(
        root=root, workspace=workspace, excludes=excludes, includes=includes,
        max_file_bytes=max_file_bytes, max_total_bytes=max_total_bytes,
        max_files=max_files, stage_dir=stage_dir)
    try:
        root_fd = os.open(root, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC)
    except PermissionError:
        raise _unreadable('project root is not readable') from None
    except OSError:
        raise _unstable('project root changed before the snapshot') from None
    try:
        try:
            root_info = os.fstat(root_fd)
        except OSError:
            raise _unreadable('project root is not readable') from None
        if not stat.S_ISDIR(root_info.st_mode):
            raise _invalid('project root is not an accessible directory')
        _scan_directory(root_fd, (), ctx)
    finally:
        os.close(root_fd)
    try:
        current = os.lstat(root)
    except OSError:
        raise _unstable('project root changed during the snapshot') from None
    if ((current.st_dev, current.st_ino) != (root_info.st_dev, root_info.st_ino)
            or not stat.S_ISDIR(current.st_mode)):
        raise _unstable('project root changed during the snapshot')
    entries = sorted(ctx.entries, key=lambda item: item['path'])
    source = _source_digest_from_entries(entries)
    manifest = _json_safe_copy({
        'schema_version': SNAPSHOT_SCHEMA_VERSION,
        'kind': SNAPSHOT_KIND,
        'source_sha256': source,
        'entries': entries,
    })
    return validate_snapshot(manifest)


def create_snapshot(project_root, *, workspace_root=None, exclude_paths=(),
                    include_paths=None, max_file_bytes=MAX_FILE_BYTES,
                    max_total_bytes=MAX_TOTAL_BYTES, max_files=MAX_FILES):
    """Return a deterministic manifest of allowed project files."""
    return _collect(project_root, workspace_root, exclude_paths, include_paths,
                    max_file_bytes, max_total_bytes, max_files, stage_dir=None)


def _serialized_snapshot(manifest):
    normalized = validate_snapshot(manifest)
    try:
        return (json.dumps(normalized, ensure_ascii=False, allow_nan=False,
                           sort_keys=True, indent=2) + '\n').encode('utf-8')
    except (TypeError, ValueError, UnicodeError, OverflowError,
            RecursionError):
        raise _invalid('snapshot manifest cannot be serialized') from None


def _fsync_directory(directory):
    flags = os.O_RDONLY | _DIRECTORY
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _force_remove(path):
    path = Path(path)
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        try:
            path.unlink()
        except OSError:
            pass
        return
    for directory, dirnames, filenames in os.walk(
            path, topdown=False, followlinks=False):
        for name in filenames:
            candidate = Path(directory) / name
            try:
                if not candidate.is_symlink():
                    os.chmod(candidate, 0o600)
                candidate.unlink()
            except OSError:
                pass
        for name in dirnames:
            candidate = Path(directory) / name
            try:
                if not candidate.is_symlink():
                    os.chmod(candidate, 0o700)
                    candidate.rmdir()
            except OSError:
                pass
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def persist_snapshot(project_root, snapshot, destination, *, workspace_root=None,
                     exclude_paths=(), include_paths=None,
                     max_file_bytes=MAX_FILE_BYTES,
                     max_total_bytes=MAX_TOTAL_BYTES, max_files=MAX_FILES):
    """Publish a new read-only snapshot artifact without clobbering."""
    normalized = validate_snapshot(snapshot)
    # Validate arguments before creating any parent or staging directory.
    _check_options(project_root, workspace_root, exclude_paths, include_paths,
                   max_file_bytes, max_total_bytes, max_files)
    payload = _serialized_snapshot(normalized)
    if len(payload) > MANIFEST_LIMIT_BYTES:
        raise _too_large('snapshot manifest exceeds the size limit')
    try:
        target = Path(destination)
    except TypeError:
        raise _invalid('snapshot destination is invalid') from None
    if os.path.lexists(target):
        raise SnapshotError('SNAPSHOT_CONFLICT',
                            'snapshot destination already exists')
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix='.rtc-snapshot-',
                                        dir=str(target.parent)))
    except OSError:
        raise _invalid('snapshot destination is unavailable') from None
    published = False
    staging_info = None
    try:
        actual = _collect(
            project_root, workspace_root, exclude_paths, include_paths,
            max_file_bytes, max_total_bytes, max_files, stage_dir=staging)
        if actual != normalized:
            raise SnapshotError('SNAPSHOT_CHANGED',
                                'project files differ from the recorded snapshot')
        for entry in normalized['entries']:
            staged = staging.joinpath(*entry['path'].split('/'))
            if entry['type'] == 'regular':
                try:
                    os.chmod(staged, 0o444 | entry['exec_bits'])
                except OSError:
                    raise _unreadable('snapshot staging file cannot be protected') from None
        manifest_path = staging / SNAPSHOT_MANIFEST_NAME
        try:
            with open(manifest_path, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(manifest_path, 0o444)
        except OSError:
            raise _unreadable('snapshot manifest cannot be written') from None
        try:
            for directory, _dirnames, _filenames in os.walk(
                    staging, topdown=False, followlinks=False):
                os.chmod(directory, 0o555)
        except OSError:
            raise _unreadable('snapshot staging directories cannot be protected') from None
        if os.path.lexists(target):
            raise SnapshotError('SNAPSHOT_CONFLICT',
                                'snapshot destination already exists')
        try:
            staging_info = os.lstat(staging)
        except OSError:
            raise _unreadable('snapshot staging directory is unavailable') from None
        try:
            os.rename(staging, target)
        except OSError:
            raise SnapshotError('SNAPSHOT_CONFLICT',
                                'snapshot destination could not be published') from None
        published = True
        try:
            _fsync_directory(target.parent)
        except OSError:
            raise _invalid('snapshot destination cannot be synced') from None
        verified = verify_snapshot(
            target, expected_source_sha256=normalized['source_sha256'])
        if verified != normalized:
            raise _tampered('snapshot artifact verification failed')
        return {
            'snapshot_path': str(target),
            'source_sha256': normalized['source_sha256'],
            'snapshot': verified,
            'created': True,
            'verified': True,
        }
    except BaseException:
        if published:
            _remove_published_if_same(target, staging_info)
        else:
            _force_remove(staging)
        raise


def _remove_published_if_same(target, expected_info):
    """Best-effort rollback of a target this call just renamed into place."""
    if expected_info is None:
        return
    try:
        current = os.lstat(target)
    except OSError:
        return
    if (not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino)
            != (expected_info.st_dev, expected_info.st_ino)):
        return
    _force_remove(target)
    try:
        _fsync_directory(target.parent)
    except OSError:
        pass


def _read_small_regular(parent_fd, name, limit, message):
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise _tampered(message) from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _tampered(message)
    if info.st_size < 0 or info.st_size > limit:
        raise _tampered(message)
    try:
        descriptor = os.open(
            name, os.O_RDONLY | _NOFOLLOW | _CLOEXEC, dir_fd=parent_fd)
    except OSError:
        raise _tampered(message) from None
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode)
                or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)):
            raise _tampered(message)
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, _READ_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise _tampered(message)
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if (not _same_file_identity(before, after) or total != before.st_size):
            raise _tampered(message)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise _tampered(message)
    except OSError:
        raise _tampered(message) from None
    finally:
        os.close(descriptor)
    return info, b''.join(chunks)


def _owned_read_only_directory(info):
    return (stat.S_IMODE(info.st_mode) == 0o555
            and info.st_uid == os.geteuid())


def load_snapshot(artifact_dir):
    """Read and validate only the read-only canonical snapshot manifest."""
    try:
        root = Path(artifact_dir)
        root_fd = os.open(root, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC)
    except (OSError, TypeError, ValueError):
        raise _tampered('snapshot artifact is unavailable or unsafe') from None
    try:
        try:
            root_info = os.fstat(root_fd)
        except OSError:
            raise _tampered('snapshot artifact root is unreadable') from None
        if (not stat.S_ISDIR(root_info.st_mode)
                or not _owned_read_only_directory(root_info)):
            raise _tampered(
                'snapshot artifact root is not read-only or not owned by verifier')
        info, raw = _read_small_regular(
            root_fd, SNAPSHOT_MANIFEST_NAME, MANIFEST_LIMIT_BYTES,
            'snapshot manifest is unavailable or unsafe')
        if stat.S_IMODE(info.st_mode) != 0o444:
            raise _tampered('snapshot manifest is not read-only')
        if info.st_uid != os.geteuid():
            raise _tampered('snapshot manifest is not owned by the verifier')
    finally:
        os.close(root_fd)
    parsed = _strict_json(raw)
    try:
        manifest = validate_snapshot(parsed)
    except SnapshotError:
        raise _tampered('snapshot manifest is invalid') from None
    if raw != _serialized_snapshot(manifest):
        raise _tampered('snapshot manifest is not in canonical form')
    return manifest


class _ArtifactScan:
    def __init__(self, root):
        self.root = root
        self.entries = []
        self.directories = {}
        self.regular_modes = {}


def _artifact_dir_listing(dir_fd):
    try:
        names = os.listdir(dir_fd)
    except OSError:
        raise _tampered('snapshot artifact directory is unreadable') from None
    for name in names:
        try:
            name.encode('utf-8')
        except UnicodeEncodeError:
            raise _tampered('snapshot artifact contains an unsafe name') from None
    return sorted(names)


def _scan_artifact_directory(dir_fd, prefix_parts, scan):
    try:
        before = os.fstat(dir_fd)
    except OSError:
        raise _tampered('snapshot artifact directory is unreadable') from None
    if not stat.S_ISDIR(before.st_mode):
        raise _tampered('snapshot artifact entry is not a directory')
    if not _owned_read_only_directory(before):
        raise _tampered(
            'snapshot artifact directory is not read-only or not owned by verifier')
    for name in _artifact_dir_listing(dir_fd):
        parts = prefix_parts + (name,)
        rel = '/'.join(parts)
        if prefix_parts == () and name == SNAPSHOT_MANIFEST_NAME:
            continue
        try:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            raise _tampered('snapshot artifact entry is unavailable') from None
        if info.st_uid != os.geteuid():
            raise _tampered('snapshot artifact entry is not owned by the verifier')
        if stat.S_ISDIR(info.st_mode):
            scan.directories[rel] = stat.S_IMODE(info.st_mode)
            try:
                child_fd = os.open(
                    name, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC,
                    dir_fd=dir_fd)
            except OSError:
                raise _tampered('snapshot artifact directory is unsafe') from None
            try:
                _scan_artifact_directory(child_fd, parts, scan)
            finally:
                os.close(child_fd)
        elif stat.S_ISLNK(info.st_mode):
            try:
                target = os.readlink(name, dir_fd=dir_fd)
            except OSError:
                raise _tampered('snapshot artifact symlink is unreadable') from None
            try:
                digest = _symlink_digest(target)
            except SnapshotError:
                raise _tampered('snapshot artifact symlink target is invalid') from None
            scan.entries.append({
                'path': rel, 'type': 'symlink', 'target': target,
                'digest': digest,
            })
        elif stat.S_ISREG(info.st_mode):
            mode = stat.S_IMODE(info.st_mode)
            if mode & 0o222:
                raise _tampered('snapshot artifact file is writable')
            limit = min(MAX_FILE_BYTES, max(1, info.st_size))
            _read_info, raw = _read_small_regular(
                dir_fd, name, limit, 'snapshot artifact file is unreadable')
            scan.regular_modes[rel] = mode
            scan.entries.append({
                'path': rel, 'type': 'regular',
                'exec_bits': mode & _EXEC_MASK,
                'size': len(raw),
                'digest': _sha256(raw),
            })
        else:
            raise _tampered('snapshot artifact contains a special file')
    try:
        after = os.fstat(dir_fd)
    except OSError:
        raise _tampered('snapshot artifact changed during verification') from None
    if not _same_file_identity(before, after):
        raise _tampered('snapshot artifact changed during verification')


def verify_snapshot(artifact_dir, *, expected_source_sha256=None):
    """Verify a read-only artifact against its manifest; return the manifest."""
    manifest = load_snapshot(artifact_dir)
    if expected_source_sha256 is not None:
        if (not isinstance(expected_source_sha256, str)
                or _DIGEST_RE.fullmatch(expected_source_sha256) is None
                or expected_source_sha256 != manifest['source_sha256']):
            raise _tampered('snapshot digest does not match the expected digest')
    try:
        root = Path(artifact_dir)
        root_fd = os.open(root, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC)
    except (OSError, TypeError, ValueError):
        raise _tampered('snapshot artifact is unavailable or unsafe') from None
    scan = _ArtifactScan(root)
    try:
        _scan_artifact_directory(root_fd, (), scan)
    finally:
        os.close(root_fd)
    actual_entries = sorted(scan.entries, key=lambda item: item['path'])
    if actual_entries != manifest['entries']:
        raise _tampered('snapshot artifact entries do not match the manifest')
    expected_dirs = set()
    for entry in manifest['entries']:
        parent = posixpath.dirname(entry['path'])
        while parent:
            expected_dirs.add(parent)
            parent = posixpath.dirname(parent)
    if set(scan.directories) != expected_dirs:
        raise _tampered('snapshot artifact directories do not match the manifest')
    if any(mode != 0o555 for mode in scan.directories.values()):
        raise _tampered('snapshot artifact directories are not read-only')
    for entry in manifest['entries']:
        if entry['type'] == 'regular':
            expected_mode = 0o444 | entry['exec_bits']
            if scan.regular_modes.get(entry['path']) != expected_mode:
                raise _tampered('snapshot artifact file mode changed')
    # Every symlink must resolve inside the artifact to an included regular file.
    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, RuntimeError):
        raise _tampered('snapshot artifact root is unavailable') from None
    regular_paths = {entry['path'] for entry in manifest['entries']
                     if entry['type'] == 'regular'}
    for entry in manifest['entries']:
        if entry['type'] != 'symlink':
            continue
        try:
            resolved = (resolved_root / entry['path']).resolve(strict=True)
        except (OSError, RuntimeError):
            raise _tampered('snapshot artifact symlink target is unavailable') from None
        if not resolved.is_relative_to(resolved_root):
            raise _tampered('snapshot artifact symlink escapes its root')
        try:
            relative = resolved.relative_to(resolved_root).as_posix()
        except ValueError:
            raise _tampered('snapshot artifact symlink escapes its root') from None
        if relative not in regular_paths:
            raise _tampered('snapshot artifact symlink target is not included')
    return validate_snapshot(manifest)


def verify_project_unchanged(project_root, snapshot, *, workspace_root=None,
                             exclude_paths=(), include_paths=None,
                             max_file_bytes=MAX_FILE_BYTES,
                             max_total_bytes=MAX_TOTAL_BYTES,
                             max_files=MAX_FILES):
    """Re-snapshot the project and require exact equality with ``snapshot``."""
    normalized = validate_snapshot(snapshot)
    actual = create_snapshot(
        project_root, workspace_root=workspace_root,
        exclude_paths=exclude_paths, include_paths=include_paths,
        max_file_bytes=max_file_bytes, max_total_bytes=max_total_bytes,
        max_files=max_files)
    if actual != normalized:
        raise SnapshotError('SNAPSHOT_CHANGED',
                            'project files differ from the recorded snapshot')
    return actual


verify_unchanged = verify_project_unchanged

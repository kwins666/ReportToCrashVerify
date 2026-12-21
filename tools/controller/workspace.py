"""Controller-owned build workspace lifecycle for recipe phase containers.

One approved project job may execute its fixed configure, build and CTest
steps in separate isolated containers.  Those containers share exactly one
controller-managed host directory bound at ``/work`` (read-write).  The
directory is created below a private ``0700`` controller directory, carries a
``0600`` ownership marker outside the mounted tree, is locked with ``flock``
for the lifetime of the job and is removed only after re-verifying marker and
directory identity.  No caller-supplied host path is ever mounted.

The leaf directory is made writable by the container's mapped non-root uid;
the private parent prevents other host accounts from traversing to it.  This
is an offline-tested manager: real rootless Docker id-mapping and mount
enforcement are NOT_RUN.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
from pathlib import Path

try:  # POSIX lock; the controller target is POSIX.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


WORKSPACE_SCHEMA_VERSION = 1
WORKSPACE_DIR_MODE = 0o700
WORKSPACE_MARKER_MODE = 0o600
WORKSPACE_LOCK_MODE = 0o600
_JOB_ID_RE = re.compile(r'job-[0-9a-f]{32}\Z')
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_OWNER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_MAX_STATE_BYTES = 64 * 1024


class WorkspaceError(ValueError):
    """Stable workspace validation/ownership error (fixed short message)."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid WorkspaceError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _current_uid():
    return os.geteuid() if hasattr(os, 'geteuid') else os.getuid()


def _lstat_private_dir(path, label):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             label + ' directory is unavailable') from None
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             label + ' directory is unavailable') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             label + ' directory must be a real directory')
    if info.st_uid != _current_uid():
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             label + ' directory owner is not the controller')
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             label + ' directory must be private (0700)')
    return info


def _ensure_private_dir(path, label):
    """Create or validate one private controller directory without symlinks."""
    path = Path(path)
    if not path.is_absolute():
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             label + ' directory must be absolute')
    parent = path.parent
    try:
        parent_info = os.lstat(parent)
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             label + ' parent directory is unavailable') from None
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             label + ' parent must be a real directory')
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             label + ' directory could not be created') from None
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 label + ' directory must be a real directory')
        os.chmod(path, 0o700)
    except WorkspaceError:
        raise
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             label + ' directory could not be prepared') from None
    return _lstat_private_dir(path, label)


def _write_private_file(path, payload):
    path = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, WORKSPACE_MARKER_MODE)
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             'workspace marker could not be created') from None
    try:
        os.fchmod(fd, WORKSPACE_MARKER_MODE)
        os.write(fd, payload)
        os.fsync(fd)
    except OSError:
        try:
            os.close(fd)
        finally:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             'workspace marker could not be written') from None
    os.close(fd)


def _read_private_json(path, label, *, code='WORKSPACE_UNSAFE'):
    path = Path(path)
    flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise WorkspaceError(code, label + ' is unavailable') from None
    except OSError:
        raise WorkspaceError(code, label + ' is unsafe') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode)
                or info.st_uid != _current_uid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise WorkspaceError(code, label + ' must be private (0600)')
        data = os.read(fd, _MAX_STATE_BYTES + 1)
        if len(data) > _MAX_STATE_BYTES:
            raise WorkspaceError(code, label + ' is too large')
    except WorkspaceError:
        raise
    except OSError:
        raise WorkspaceError(code, label + ' is unavailable') from None
    finally:
        os.close(fd)
    try:
        value = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError, RecursionError):
        raise WorkspaceError(code, label + ' is malformed') from None
    if not isinstance(value, dict):
        raise WorkspaceError(code, label + ' is malformed')
    return value


def marker_path(workspaces_root, job_id):
    return Path(workspaces_root) / (job_id + '.workspace.json')


def lock_path(workspaces_root, job_id):
    return Path(workspaces_root) / (job_id + '.lock')


def _validate_owner_fields(job_id, plan_id, run_id, owner_token):
    if not isinstance(job_id, str) or _JOB_ID_RE.fullmatch(job_id) is None:
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace job id is invalid')
    if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace plan id is invalid')
    if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace run id is invalid')
    if (not isinstance(owner_token, str)
            or _OWNER_RE.fullmatch(owner_token) is None):
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace owner token is invalid')


class BuildWorkspace:
    """One locked, marked, controller-owned bind-mount workspace for a job."""

    def __init__(self, *, workspaces_root, job_id, plan_id, run_id,
                 owner_token, path, marker, lock_fd, dir_identity,
                 lock_identity=None):
        self.workspaces_root = Path(workspaces_root)
        self.job_id = job_id
        self.plan_id = plan_id
        self.run_id = run_id
        self.owner_token = owner_token
        self.path = Path(path)
        self.marker_path = Path(marker)
        self.lock_path = lock_path(self.workspaces_root, job_id)
        self._lock_fd = lock_fd
        self._dir_identity = dir_identity
        self._lock_identity = lock_identity
        self._cleaned = False

    @classmethod
    def create(cls, workspaces_root, *, job_id, plan_id, run_id, owner_token,
               container_uid=None, container_gid=None):
        _validate_owner_fields(job_id, plan_id, run_id, owner_token)
        root = Path(workspaces_root)
        if not root.is_absolute():
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace root must be absolute')
        _ensure_private_dir(root, 'workspace root')
        path = root / job_id
        marker = marker_path(root, job_id)
        lock = lock_path(root, job_id)
        if os.path.lexists(path) or os.path.lexists(marker) or os.path.lexists(lock):
            raise WorkspaceError('WORKSPACE_IN_USE',
                                 'workspace for this job already exists')
        lock_flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            lock_flags |= os.O_NOFOLLOW
        try:
            lock_fd = os.open(lock, lock_flags, WORKSPACE_LOCK_MODE)
        except OSError:
            raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                 'workspace lock could not be created') from None
        try:
            os.fchmod(lock_fd, WORKSPACE_LOCK_MODE)
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            try:
                os.unlink(lock)
            except OSError:
                pass
            raise WorkspaceError('WORKSPACE_IN_USE',
                                 'workspace lock is already held') from None
        lock_info = os.fstat(lock_fd)
        lock_identity = (lock_info.st_dev, lock_info.st_ino)
        try:
            try:
                os.mkdir(path, WORKSPACE_DIR_MODE)
            except OSError:
                raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                     'workspace directory could not be created') from None
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise WorkspaceError('WORKSPACE_UNSAFE',
                                     'workspace is not a real directory')
            # The private 0700 parent is the host access boundary.  A real
            # rootless/rootful daemon maps the container 65532 uid to another
            # host uid, so grant write/traverse on this leaf only; other host
            # accounts cannot traverse the 0700 parent to reach it and the
            # host controller keeps ownership for verified cleanup.
            os.chmod(path, 0o777)
            doc = {
                'schema_version': WORKSPACE_SCHEMA_VERSION,
                'kind': 'rtc-build-workspace',
                'job_id': job_id,
                'plan_id': plan_id,
                'run_id': run_id,
                'owner_token': owner_token,
                'directory': job_id,
                'dev': info.st_dev,
                'ino': info.st_ino,
            }
            payload = json.dumps(doc, sort_keys=True, ensure_ascii=False,
                                 separators=(',', ':')).encode('utf-8') + b'\n'
            _write_private_file(marker, payload)
            final_info = os.lstat(path)
            if ((final_info.st_dev, final_info.st_ino)
                    != (info.st_dev, info.st_ino)):
                raise WorkspaceError('WORKSPACE_UNSAFE',
                                     'workspace identity changed during creation')
            return cls(
                workspaces_root=root, job_id=job_id, plan_id=plan_id,
                run_id=run_id, owner_token=owner_token, path=path,
                marker=marker, lock_fd=lock_fd,
                dir_identity=(info.st_dev, info.st_ino),
                lock_identity=lock_identity)
        except BaseException:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            try:
                if path.exists() and not path.is_symlink():
                    shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass
            for leftover in (marker, lock):
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
            raise

    @classmethod
    def reclaim(cls, workspaces_root, *, job_id, plan_id, run_id,
                owner_token, expected_lock_identity=None):
        """Reacquire an orphan workspace lock after its controller died.

        The marker, directory identity, owner token and private parent are
        revalidated.  flock on the same inode refuses a concurrent live owner.
        A missing directory with a matching marker, or an orphan lock after a
        completed cleanup, is safe to finish because cleanup removes the
        directory before this metadata.  Returns a handle when the workspace
        still exists, or None when only stale metadata was removed.
        """
        _validate_owner_fields(job_id, plan_id, run_id, owner_token)
        root = Path(workspaces_root)
        if not root.is_absolute():
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace root must be absolute')
        _lstat_private_dir(root, 'workspace root')
        path = root / job_id
        marker = marker_path(root, job_id)
        lock = lock_path(root, job_id)
        doc = None
        path_exists = os.path.lexists(path)
        if os.path.lexists(marker):
            doc = _read_private_json(marker, 'workspace marker')
            expected = {
                'schema_version': WORKSPACE_SCHEMA_VERSION,
                'kind': 'rtc-build-workspace',
                'job_id': job_id,
                'plan_id': plan_id,
                'run_id': run_id,
                'owner_token': owner_token,
                'directory': job_id,
            }
            if (set(doc) != set(expected) | {'dev', 'ino'}
                    or any(doc.get(k) != v for k, v in expected.items())
                    or type(doc.get('dev')) is not int
                    or type(doc.get('ino')) is not int):
                raise WorkspaceError(
                    'WORKSPACE_UNSAFE',
                    'workspace marker does not match ownership')
        elif path_exists:
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace marker is missing')
        info = None
        if path_exists:
            try:
                info = os.lstat(path)
            except OSError:
                raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                     'workspace is unavailable') from None
            if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != _current_uid()
                    or (info.st_dev, info.st_ino) != (doc['dev'], doc['ino'])
                    or str(path.resolve(strict=True))
                    != str(root.resolve(strict=True) / job_id)):
                raise WorkspaceError('WORKSPACE_UNSAFE',
                                     'workspace identity is unsafe')
        if fcntl is None:
            raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                 'workspace lock is unavailable')
        flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
        if not os.path.lexists(lock):
            # Recovery must never manufacture a replacement lock: a live old
            # controller may still own the previous inode's flock.  Callers
            # handle a completely clean, metadata-free terminal record without
            # taking this path.
            raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                 'workspace original lock is missing')
        existing = True
        try:
            lock_fd = os.open(lock, flags)
        except OSError:
            raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                 'workspace lock is unavailable') from None
        try:
            opened = os.fstat(lock_fd)
            if (opened.st_uid != _current_uid()
                    or stat.S_IMODE(opened.st_mode) != WORKSPACE_LOCK_MODE):
                raise WorkspaceError('WORKSPACE_UNSAFE',
                                     'workspace lock identity changed')
            if (existing or path_exists or doc is not None):
                if expected_lock_identity is not None and (
                        not isinstance(expected_lock_identity, (tuple, list))
                        or len(expected_lock_identity) != 2
                        or any(type(item) is not int
                               for item in expected_lock_identity)
                        or (opened.st_dev, opened.st_ino)
                        != tuple(expected_lock_identity)):
                    raise WorkspaceError(
                        'WORKSPACE_UNSAFE',
                        'workspace lock is not the original owned inode')
            if existing:
                lock_info = os.lstat(lock)
                if ((opened.st_dev, opened.st_ino)
                        != (lock_info.st_dev, lock_info.st_ino)
                        or stat.S_ISLNK(lock_info.st_mode)):
                    raise WorkspaceError('WORKSPACE_UNSAFE',
                                         'workspace lock identity changed')
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            if not existing:
                try:
                    os.unlink(lock)
                except OSError:
                    pass
            raise WorkspaceError('WORKSPACE_IN_USE',
                                 'workspace is still owned') from None
        except BaseException:
            os.close(lock_fd)
            if not existing:
                try:
                    os.unlink(lock)
                except OSError:
                    pass
            raise
        try:
            if doc is None or not path_exists:
                # Cleanup order is rmdir -> unlink(marker) -> unlock/unlink.
                # Therefore a matching marker without its directory, or just
                # the old lock file, is a completed cleanup interrupted near
                # its end, not a live workspace to delete again.
                if doc is not None:
                    if _read_private_json(marker, 'workspace marker') != doc:
                        raise WorkspaceError(
                            'WORKSPACE_UNSAFE',
                            'workspace marker changed during reclaim')
                    os.unlink(marker)
                k, self_path = lock, os.lstat(lock)
                if (stat.S_ISLNK(self_path.st_mode)
                        or not stat.S_ISREG(self_path.st_mode)
                        or self_path.st_uid != _current_uid()
                        or stat.S_IMODE(self_path.st_mode)
                        != WORKSPACE_LOCK_MODE
                        or (self_path.st_dev, self_path.st_ino)
                        != (opened.st_dev, opened.st_ino)):
                    raise WorkspaceError('WORKSPACE_UNSAFE',
                                         'workspace lock is unsafe')
                handle = cls(
                    workspaces_root=root, job_id=job_id, plan_id=plan_id,
                    run_id=run_id, owner_token=owner_token, path=path,
                    marker=marker, lock_fd=lock_fd,
                    dir_identity=((doc['dev'], doc['ino'])
                                  if doc is not None else (0, 0)),
                    lock_identity=(opened.st_dev, opened.st_ino))
                handle._cleaned = True
                return handle
            handle = cls(workspaces_root=root, job_id=job_id,
                         plan_id=plan_id, run_id=run_id,
                         owner_token=owner_token, path=path,
                         marker=marker, lock_fd=lock_fd,
                         dir_identity=(info.st_dev, info.st_ino),
                         lock_identity=(opened.st_dev, opened.st_ino))
            handle.validate()
            return handle
        except BaseException:
            if lock_fd is not None:
                os.close(lock_fd)
            if not existing:
                try:
                    os.unlink(lock)
                except OSError:
                    pass
            raise

    def validate(self):
        """Revalidate marker, directory identity, mode and held lock."""
        root_info = _lstat_private_dir(self.workspaces_root, 'workspace root')
        if root_info is None:  # pragma: no cover
            raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace root is invalid')
        doc = _read_private_json(self.marker_path, 'workspace marker')
        expected = {
            'schema_version': WORKSPACE_SCHEMA_VERSION,
            'kind': 'rtc-build-workspace',
            'job_id': self.job_id,
            'plan_id': self.plan_id,
            'run_id': self.run_id,
            'owner_token': self.owner_token,
            'directory': self.job_id,
        }
        if set(doc) != set(expected) | {'dev', 'ino'} or any(
                doc.get(key) != value for key, value in expected.items()):
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace marker does not match ownership')
        if type(doc.get('dev')) is not int or type(doc.get('ino')) is not int:
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace marker identity is invalid')
        try:
            path_info = os.lstat(self.path)
        except OSError:
            raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                                 'workspace directory is unavailable') from None
        if stat.S_ISLNK(path_info.st_mode) or not stat.S_ISDIR(path_info.st_mode):
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace is not a real directory')
        if (path_info.st_dev, path_info.st_ino) != (doc['dev'], doc['ino']):
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace directory identity changed')
        if path_info.st_uid != _current_uid():
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace directory owner is not the controller')
        try:
            lock_info = os.lstat(self.lock_path)
        except OSError:
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace lock is unavailable') from None
        if (stat.S_ISLNK(lock_info.st_mode)
                or not stat.S_ISREG(lock_info.st_mode)
                or lock_info.st_uid != _current_uid()
                or stat.S_IMODE(lock_info.st_mode) != WORKSPACE_LOCK_MODE):
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace lock is unsafe')
        return str(self.path.resolve(strict=True))

    def cleanup(self):
        """Remove only this verified owned workspace; idempotent."""
        if self._cleaned:
            self._release_lock()
            return 'CLEAN'
        try:
            self.validate()
        except WorkspaceError:
            return 'CLEANUP_PENDING'
        # The mounted leaf is writable by the container, so every descendant
        # may be attacker-controlled and can be renamed concurrently.  Never
        # traverse or delete by a host pathname: open each directory with a
        # dirfd-relative O_NOFOLLOW|O_DIRECTORY descriptor, verify it is a real
        # directory owned by the controller with the expected identity, and
        # unlink/rmdir entries only relative to that already-open dirfd.  Any
        # mismatch refuses cleanup and leaves the handle usable for retry.
        if not (hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY')
                and hasattr(os, 'O_CLOEXEC')):
            return 'CLEANUP_PENDING'
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent_fd = None
        root_fd = None
        try:
            parent_fd = os.open(self.workspaces_root, dir_flags)
            parent_fd_info = os.fstat(parent_fd)
            try:
                parent_path_info = os.lstat(self.workspaces_root)
            except OSError:
                return 'CLEANUP_PENDING'
            if (not stat.S_ISDIR(parent_fd_info.st_mode)
                    or stat.S_ISLNK(parent_fd_info.st_mode)
                    or parent_fd_info.st_uid != _current_uid()
                    or stat.S_IMODE(parent_fd_info.st_mode) != 0o700
                    or (parent_fd_info.st_dev, parent_fd_info.st_ino)
                    != (parent_path_info.st_dev, parent_path_info.st_ino)):
                return 'CLEANUP_PENDING'
            root_fd = os.open(self.job_id, dir_flags, dir_fd=parent_fd)
            root_info = os.fstat(root_fd)
            if (not stat.S_ISDIR(root_info.st_mode)
                    or stat.S_ISLNK(root_info.st_mode)
                    or root_info.st_uid != _current_uid()
                    or (root_info.st_dev, root_info.st_ino)
                    != (self._dir_identity[0], self._dir_identity[1])):
                return 'CLEANUP_PENDING'
            self._remove_descendants(root_fd, _current_uid())
            # Re-verify the leaf name still denotes the same opened directory
            # before removing it relative to the verified private parent fd.
            try:
                final_info = os.stat(self.job_id, dir_fd=parent_fd,
                                     follow_symlinks=False)
            except OSError:
                return 'CLEANUP_PENDING'
            if (stat.S_ISLNK(final_info.st_mode)
                    or not stat.S_ISDIR(final_info.st_mode)
                    or (final_info.st_dev, final_info.st_ino)
                    != (root_info.st_dev, root_info.st_ino)):
                return 'CLEANUP_PENDING'
            os.rmdir(self.job_id, dir_fd=parent_fd)
            try:
                os.unlink(self.marker_path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        except OSError:
            return 'CLEANUP_PENDING'
        finally:
            for fd in (root_fd, parent_fd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        self._cleaned = True
        self._release_lock()
        return 'CLEAN'

    @staticmethod
    def _remove_descendants(dir_fd, owner_uid):
        """Clear one verified directory fd without pathname traversal."""
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        for name in os.listdir(dir_fd):
            if (not isinstance(name, str) or name in ('', '.', '..')
                    or '/' in name or '\x00' in name):
                raise PermissionError('unsafe workspace entry name')
            try:
                info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode):
                # Remove the symlink itself; never dereference it.
                os.unlink(name, dir_fd=dir_fd)
                continue
            if stat.S_ISDIR(info.st_mode):
                child_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                try:
                    child_info = os.fstat(child_fd)
                    if (not stat.S_ISDIR(child_info.st_mode)
                            or stat.S_ISLNK(child_info.st_mode)
                            or child_info.st_uid != owner_uid
                            or (child_info.st_dev, child_info.st_ino)
                            != (info.st_dev, info.st_ino)):
                        raise PermissionError('unsafe workspace descendant')
                    BuildWorkspace._remove_descendants(child_fd, owner_uid)
                finally:
                    os.close(child_fd)
                try:
                    again = os.stat(name, dir_fd=dir_fd,
                                    follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if (stat.S_ISLNK(again.st_mode)
                        or not stat.S_ISDIR(again.st_mode)
                        or (again.st_dev, again.st_ino)
                        != (child_info.st_dev, child_info.st_ino)):
                    raise PermissionError('workspace entry changed during cleanup')
                os.rmdir(name, dir_fd=dir_fd)
                continue
            # Regular files, FIFOs, sockets and other non-directory entries
            # are unlinked relative to this already-open directory fd.
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue

    def _release_lock(self, *, unlink=True):
        fd, self._lock_fd = self._lock_fd, None
        if fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        if unlink:
            try:
                os.unlink(self.lock_path)
            except OSError:
                pass

    def __del__(self):  # pragma: no cover - best effort descriptor cleanup
        try:
            self._release_lock()
        except Exception:
            pass


def validate_for_mount(workspace_dir, *, plan_id, run_id, job_id=None,
                       owner_token=None):
    """Validate a controller-created workspace path before bind-mounting it.

    Returns the resolved absolute path or raises :class:`WorkspaceError`.
    The marker must match the plan/run and the directory must be a real
    directory below the private workspaces root named by the marker.
    """
    if not isinstance(workspace_dir, (str, os.PathLike)):
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is invalid')
    try:
        raw = os.fspath(workspace_dir)
    except TypeError:
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is invalid') from None
    if not isinstance(raw, str) or not raw or raw.startswith('-'):
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is invalid')
    if any(char in raw for char in (',', '"', '\n', '\r', '\x00', '\t')):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace path cannot be represented safely')
    path = Path(raw)
    if not path.is_absolute():
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace path must be absolute')
    if path.name != path.name.strip() or path.name in ('', '.', '..'):
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is invalid')
    root = path.parent
    if path.parent.name == '' or path.parent.parent.name == '':
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is invalid')
    _lstat_private_dir(root, 'workspace root')
    marker = marker_path(root, path.name)
    doc = _read_private_json(marker, 'workspace marker')
    expected = {
        'schema_version': WORKSPACE_SCHEMA_VERSION,
        'kind': 'rtc-build-workspace',
        'job_id': path.name,
        'plan_id': plan_id,
        'run_id': run_id,
        'directory': path.name,
    }
    allowed_keys = {'schema_version', 'kind', 'job_id', 'plan_id', 'run_id',
                    'owner_token', 'directory', 'dev', 'ino'}
    if set(doc) != allowed_keys:
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace marker does not match ownership')
    if job_id is not None:
        expected['job_id'] = job_id
    if owner_token is not None:
        expected['owner_token'] = owner_token
    for key, value in expected.items():
        if doc.get(key) != value:
            raise WorkspaceError('WORKSPACE_UNSAFE',
                                 'workspace marker does not match ownership')
    if (not isinstance(doc.get('owner_token'), str)
            or _OWNER_RE.fullmatch(doc['owner_token']) is None):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace marker owner is invalid')
    try:
        info = os.lstat(path)
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             'workspace directory is unavailable') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace is not a real directory')
    if info.st_uid != _current_uid():
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace directory owner is not the controller')
    if type(doc.get('dev')) is not int or type(doc.get('ino')) is not int:
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace marker identity is invalid')
    if (info.st_dev, info.st_ino) != (doc['dev'], doc['ino']):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace directory identity changed')
    try:
        resolved = str(path.resolve(strict=True))
    except (OSError, RuntimeError):
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             'workspace directory is unavailable') from None
    if resolved != str(root.resolve(strict=True) / path.name):
        raise WorkspaceError('WORKSPACE_UNSAFE', 'workspace path is unsafe')
    return resolved


def validate_mount_identity(workspace_dir, *, plan_id, run_id,
                            job_id=None, owner_token=None):
    """Validate a mount workspace and return its canonical inode identity."""
    resolved = validate_for_mount(
        workspace_dir, plan_id=plan_id, run_id=run_id,
        job_id=job_id, owner_token=owner_token)
    try:
        info = os.lstat(resolved)
    except OSError:
        raise WorkspaceError('WORKSPACE_UNAVAILABLE',
                             'workspace directory is unavailable') from None
    if (not stat.S_ISDIR(info.st_mode)
            or info.st_uid != _current_uid()):
        raise WorkspaceError('WORKSPACE_UNSAFE',
                             'workspace directory is not owned by the controller')
    return {'path': resolved, 'dev': info.st_dev, 'ino': info.st_ino}


__all__ = [
    'BuildWorkspace', 'WORKSPACE_DIR_MODE', 'WORKSPACE_LOCK_MODE',
    'WORKSPACE_MARKER_MODE', 'WORKSPACE_SCHEMA_VERSION', 'WorkspaceError',
    'lock_path', 'marker_path', 'validate_for_mount',
    'validate_mount_identity',
]

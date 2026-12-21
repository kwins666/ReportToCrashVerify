"""Fail-closed Docker executor adapter driven by an injected command runner.

This module never imports a Docker SDK or talks to a daemon by itself.  The
real adapter only *represents* Docker operations as fixed argument lists and
hands them to an injected runner.  The default :class:`SubprocessRunner` uses
``subprocess.run(argv, shell=False)`` with a quiet explicit environment; tests
inject a purely in-process fake runner and no real Docker command is run.

Security properties enforced structurally:

* only the fixed Docker operations ``version, info, image inspect, create,
  inspect, start, wait, kill, rm`` are ever issued; there is no pull, build,
  load, run, ps, system prune, volume prune or network prune path;
* ``image inspect`` checks that the exact approved digest already exists
  locally and matches the plan platform; a missing image is never pulled;
* ``prepare`` verifies the read-only source snapshot artifact against the
  plan's ``source_sha256`` before constructing any container command;
* the create argv is an argument list (never a shell string) built solely from
  the immutable plan, verified snapshot path, controller-owned fixed command
  and resolved finite limits: non-root user, read-only root, drop ALL caps,
  no-new-privileges, no network, no host namespaces, no devices, no Docker
  socket, read-only snapshot bind mount and bounded tmpfs work dirs;
* before ``start`` the daemon's effective inspect document is checked against
  every required isolation/resource property.  Any missing or unverifiable
  property returns ``BLOCKED`` and the unstarted owned container is removed;
* cleanup only ever targets the controller-recorded container id after
  re-checking its managed/owner/job/plan labels and name.  Ownership mismatch
  never issues ``rm`` and leaves ``CLEANUP_PENDING`` for explicit reconcile.

Limitations: this is an offline-tested adapter.  Real Docker (rootless daemon,
cgroup limits, seccomp, mount propagation and the actual container runtime)
has NOT been exercised here.  An injected fake runner makes the result
``simulated: True``/``executed_real: False``.  Ownership records are in-memory
only; durable cross-restart reconciliation belongs to Task 8.  Rootless Docker
is a hard requirement or an effective user-namespace daemon marker must be
reported by ``docker info``; inability to prove it blocks.  Read-only root,
seccomp and cgroup limits reduce risk but are not claimed as an absolute
security boundary.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import execution_plan
import source_snapshot
from tools.controller import recipes as _recipes
from tools.controller import workspace as _workspace
from tools.controller.executor import (
    Executor, ExecutorError, ExecutionPlan, NOT_VERIFIED_ENFORCEMENT,
    PreparedJob, new_job_id, result_template,
)

BACKEND = 'docker'
RULE = 'docker-fail-closed-v1'
DOCKER_ENFORCEMENT = 'DOCKER_DAEMON_AND_CONTAINER_CONFIG'
MIN_SERVER_VERSION = (24, 0, 0)
CONTAINER_UID = 65532
CONTAINER_GID = 65532
MAX_TMP_BYTES = 64 * 1024 * 1024
DEFAULT_CONTROL_TIMEOUT = 30
DEFAULT_PROBE_TIMEOUT = 15
MAX_RUNNER_OUTPUT_BYTES = 4 * 1024 * 1024
DOCKER_EXECUTABLE = 'docker'
DEFAULT_FIXED_COMMAND = ('/bin/true',)

LABEL_MANAGED = 'rtc.controller.managed'
LABEL_OWNER = 'rtc.controller.owner'
LABEL_JOB = 'rtc.controller.job'
LABEL_PLAN = 'rtc.controller.plan'
_LABEL_OWNER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
_HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_JOB_ID_RE = re.compile(r'job-[0-9a-f]{32}\Z')
_VERSION_RE = re.compile(r'(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?\Z')
_SIZE_RE = re.compile(r'[0-9]+\Z')
_ARCH_ALIASES = {
    'x86_64': 'amd64', 'amd64': 'amd64', 'x86-64': 'amd64',
    'aarch64': 'arm64', 'arm64': 'arm64', 'armv8': 'arm64',
}

# Only these argv templates may ever be produced by this adapter.
_ALLOWED_OPERATIONS = frozenset({
    'version', 'info', 'image-inspect', 'create', 'inspect', 'start',
    'wait', 'kill', 'rm',
})
_OPERATION_BY_PREFIX = {
    ('version',): 'version',
    ('info',): 'info',
    ('image', 'inspect'): 'image-inspect',
    ('create',): 'create',
    ('inspect',): 'inspect',
    ('start',): 'start',
    ('wait',): 'wait',
    ('kill',): 'kill',
    ('rm',): 'rm',
}


@dataclass(frozen=True)
class CommandResult:
    """Finite result of one injected runner call."""

    returncode: int
    stdout: object = ''
    stderr: object = ''

    def __post_init__(self):
        if type(self.returncode) is not int:
            raise ValueError('returncode must be an int')


class RunnerTimeout(Exception):
    """The injected runner hit the controller-supplied deadline."""


class SubprocessRunner:
    """Real argv-only runner (not used by offline tests).

    ``shell=False`` is always used.  The child receives only the explicit
    quiet environment below (or a mapping supplied by the trusted controller
    deployment); real HOME/agent credentials are never inherited implicitly.
    Configure the approved rootless daemon endpoint explicitly through the
    deployment environment (for example ``DOCKER_HOST`` pointing at the
    controller-local Unix socket).  TCP endpoints are not opened by this
    module itself; Docker CLI configuration is a deployment responsibility.
    """

    def __init__(self, *, executable=DOCKER_EXECUTABLE, environment=None,
                 max_output_bytes=MAX_RUNNER_OUTPUT_BYTES):
        if environment is None:
            environment = {'PATH': '/usr/bin:/bin:/usr/local/bin'}
        if (not isinstance(executable, str) or not executable
                or '\x00' in executable
                or not (executable == DOCKER_EXECUTABLE
                        or (executable.startswith('/')
                            and os.path.basename(executable) == DOCKER_EXECUTABLE
                            and '..' not in executable.split('/')))):
            raise ValueError('runner only permits the docker executable')
        self._executable = executable
        if not isinstance(environment, Mapping):
            raise ValueError('runner environment must be a mapping')
        clean = {}
        for key, value in environment.items():
            if (not isinstance(key, str) or not key
                    or not isinstance(value, str)
                    or '\x00' in key or '\x00' in value or '=' in key):
                raise ValueError('runner environment is invalid')
            clean[key] = value
        if type(max_output_bytes) is not int or max_output_bytes < 1024:
            raise ValueError('max_output_bytes is invalid')
        self._environment = clean
        self._max_output_bytes = max_output_bytes

    def _validate_argv(self, argv):
        if (not isinstance(argv, (list, tuple))
                or isinstance(argv, (str, bytes, bytearray)) or not argv
                or any(not isinstance(item, str) or not item or '\x00' in item
                       for item in argv)):
            raise ValueError('runner requires a non-empty argument list')
        if argv[0] != self._executable:
            raise ValueError('only the fixed docker executable is permitted')

    def run(self, argv, *, timeout):
        self._validate_argv(argv)
        if type(timeout) is not int or timeout < 1:
            raise ValueError('timeout must be a positive integer')
        try:
            completed = subprocess.run(
                list(argv), shell=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout, check=False, close_fds=True,
                env=dict(self._environment))
        except subprocess.TimeoutExpired:
            raise RunnerTimeout('command deadline exceeded') from None
        except OSError:
            raise OSError('runner executable unavailable') from None
        stdout = completed.stdout
        stderr = completed.stderr
        if len(stdout) > self._max_output_bytes or len(stderr) > self._max_output_bytes:
            return CommandResult(returncode=125, stdout=b'', stderr=b'')
        return CommandResult(returncode=completed.returncode,
                             stdout=stdout, stderr=stderr)


def _normalize_architecture(value):
    if not isinstance(value, str):
        return None
    return _ARCH_ALIASES.get(value.strip().lower())


def _parse_version(value):
    if not isinstance(value, str):
        return None
    match = _VERSION_RE.fullmatch(value.strip())
    if match is None:
        return None
    return tuple(int(part or 0) for part in match.groups())


def _strict_positive_int(value):
    return type(value) is int and value > 0


def _strict_nonnegative_int(value):
    return type(value) is int and value >= 0


def _text(value):
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8')
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        return value
    return None


def _raw_stderr_has_missing(value):
    text = _text(value)
    if text is None:
        return False
    lowered = text.lower()
    return ('no such container' in lowered or 'no such object' in lowered
            or 'no such image' in lowered)


def _tmpfs_allocations(limits):
    total = limits.temp_disk_bytes
    if type(total) is not int or total < 2:
        raise ExecutorError('INVALID_LIMITS', 'temporary disk limit is too small')
    tmp_bytes = max(1, min(MAX_TMP_BYTES, total // 4))
    work_bytes = total - tmp_bytes
    if tmp_bytes < 1 or work_bytes < 1:
        raise ExecutorError('INVALID_LIMITS', 'temporary disk limit is too small')
    return tmp_bytes, work_bytes


def _safe_snapshot_path(value):
    if not isinstance(value, (str, os.PathLike)):
        raise ExecutorError('INVALID_SNAPSHOT', 'snapshot directory is invalid')
    try:
        raw = os.fspath(value)
        path = Path(raw)
    except (TypeError, ValueError, OSError):
        raise ExecutorError('INVALID_SNAPSHOT', 'snapshot directory is invalid') from None
    if not isinstance(raw, str) or not path.is_absolute():
        raise ExecutorError('INVALID_SNAPSHOT', 'snapshot directory must be absolute')
    try:
        resolved = str(path.resolve(strict=True))
    except (OSError, RuntimeError):
        raise ExecutorError('INVALID_SNAPSHOT', 'snapshot directory is unavailable') from None
    if any(char in resolved for char in (',', '"', '\n', '\r', '\x00', '\t')):
        raise ExecutorError('UNSAFE_SNAPSHOT_PATH', 'snapshot path cannot be represented safely')
    if not resolved.startswith('/') or resolved == '/':
        raise ExecutorError('UNSAFE_SNAPSHOT_PATH', 'snapshot path cannot be represented safely')
    return resolved


def _ownership_matches(document, *, resource_id, owner_token, job_id, plan_id,
                       container_name):
    if not isinstance(document, Mapping):
        return False
    if document.get('Id') != resource_id:
        return False
    if document.get('Name') != '/' + container_name:
        return False
    config = document.get('Config')
    if not isinstance(config, Mapping):
        return False
    labels = config.get('Labels')
    if not isinstance(labels, Mapping):
        return False
    expected = {
        LABEL_MANAGED: 'true',
        LABEL_OWNER: owner_token,
        LABEL_JOB: job_id,
        LABEL_PLAN: plan_id,
    }
    return all(labels.get(key) == value for key, value in expected.items())


def _parse_tmpfs_options(spec):
    if not isinstance(spec, str) or not spec or any(
            char in spec for char in ('\n', '\r', '\x00', ' ', '\t')):
        return None
    parsed = {}
    for item in spec.split(','):
        if not item:
            return None
        if '=' in item:
            key, value = item.split('=', 1)
            if not key or not value or key in parsed:
                return None
            parsed[key] = value
        else:
            if item in parsed:
                return None
            parsed[item] = True
    return parsed


def verify_container_isolation(document, *, plan, limits, snapshot_dir,
                               uid=CONTAINER_UID, gid=CONTAINER_GID,
                               workspace_dir=None, workspace_capacity=None):
    """Return sorted names of every required effective property not proven.

    Missing fields are treated exactly like wrong values: an unverifiable
    property is absent evidence and blocks before ``docker start``.
    """
    missing = set()
    if not isinstance(document, Mapping):
        return ('container_document',)
    config = document.get('Config') if isinstance(document.get('Config'), Mapping) else {}
    host = document.get('HostConfig') if isinstance(document.get('HostConfig'), Mapping) else {}

    def require(container, key, check, label):
        if key not in container or not check(container.get(key)):
            missing.add(label)

    require(host, 'ReadonlyRootfs', lambda value: value is True, 'read_only_root')
    expected_user = f'{uid}:{gid}'
    require(config, 'User', lambda value: value == expected_user,
            'nonroot_user')
    require(host, 'CapDrop',
            lambda value: isinstance(value, list) and any(
                isinstance(item, str) and item.lower() == 'all' for item in value),
            'drop_all_capabilities')
    require(host, 'CapAdd', lambda value: value in (None, []),
            'no_added_capabilities')

    def security_options(value):
        return (isinstance(value, list)
                and all(isinstance(item, str) for item in value))

    def has_no_new_privileges(value):
        if not security_options(value):
            return False
        return any(item.strip().lower() in (
            'no-new-privileges:true', 'no-new-privileges=true') for item in value)

    def seccomp_safe(value):
        if not security_options(value):
            return False
        for item in value:
            lowered = item.strip().lower()
            if 'seccomp' in lowered:
                if 'unconfined' in lowered:
                    return False
                if not ('builtin' in lowered or lowered in (
                        'seccomp=default', 'seccomp:default')):
                    return False
        return True

    require(host, 'SecurityOpt', has_no_new_privileges, 'no_new_privileges')
    require(host, 'SecurityOpt', seccomp_safe, 'seccomp')
    require(host, 'NetworkMode', lambda value: value == 'none', 'no_network')
    require(host, 'IpcMode', lambda value: value == 'none', 'ipc_namespace')
    require(host, 'PidMode', lambda value: value in ('', 'private'),
            'pid_namespace')
    require(host, 'UTSMode', lambda value: value in ('', 'private'),
            'uts_namespace')
    require(host, 'UsernsMode', lambda value: value in ('', 'private'),
            'user_namespace')
    require(host, 'CgroupnsMode', lambda value: value == 'private',
            'cgroup_namespace')
    require(host, 'Privileged', lambda value: value is False, 'no_privileged')
    require(host, 'Devices', lambda value: value in (None, []), 'no_devices')
    require(host, 'DeviceRequests', lambda value: value in (None, []),
            'no_device_requests')
    require(host, 'Runtime', lambda value: value == 'runc', 'runtime')

    try:
        expected_snapshot = str(Path(snapshot_dir).resolve(strict=True))
    except (OSError, RuntimeError, TypeError, ValueError):
        expected_snapshot = None
    expected_workspace = None
    if workspace_dir is not None:
        try:
            expected_workspace = str(Path(workspace_dir).resolve(strict=True))
        except (OSError, RuntimeError, TypeError, ValueError):
            expected_workspace = None
    capacity_limit_bytes = None
    if workspace_dir is not None:
        capacity = workspace_capacity
        try:
            limit_bytes = (capacity.get('limit_bytes')
                           if isinstance(capacity, Mapping) else None)
            current_info = os.lstat(expected_workspace)
        except (OSError, TypeError, ValueError):
            limit_bytes = None
            current_info = None
        if (not isinstance(capacity, Mapping)
                or capacity.get('verified') is not True
                or expected_workspace is None
                or capacity.get('workspace') != expected_workspace
                or capacity.get('mount_type') != 'bind'
                or type(capacity.get('dev')) is not int
                or type(capacity.get('ino')) is not int
                or type(limit_bytes) is not int or limit_bytes < 1
                or limit_bytes > 2 ** 63 - 1
                or current_info is None
                or not stat.S_ISDIR(current_info.st_mode)
                or current_info.st_uid != os.geteuid()
                or current_info.st_dev != capacity.get('dev')
                or current_info.st_ino != capacity.get('ino')):
            missing.add('workspace_capacity_unverified')
        else:
            capacity_limit_bytes = limit_bytes
    mounts = document.get('Mounts')
    bind_mounts = []
    extra_mounts = False
    socket_path = False

    def suspicious(path):
        if not isinstance(path, str):
            return False
        normalized = path.rstrip('/')
        return (normalized.endswith('/docker.sock')
                or normalized in ('/var/run', '/run', '/var/run/docker.sock'))

    if not isinstance(mounts, list):
        missing.add('readonly_snapshot_mount')
        mounts = []
    for entry in mounts:
        if not isinstance(entry, Mapping):
            extra_mounts = True
            continue
        mount_type = entry.get('Type')
        source = entry.get('Source')
        destination = entry.get('Destination')
        if suspicious(source) or suspicious(destination):
            socket_path = True
        if mount_type == 'bind':
            bind_mounts.append(entry)
        elif (mount_type == 'tmpfs'
              and destination in (('/tmp',) if workspace_dir is not None
                                  else ('/tmp', '/work'))):
            continue
        else:
            extra_mounts = True
    expected_bind = [entry for entry in bind_mounts
                     if entry.get('Destination') == '/src']
    if len(expected_bind) != 1:
        missing.add('readonly_snapshot_mount')
    else:
        entry = expected_bind[0]
        if (entry.get('Source') != expected_snapshot
                or entry.get('RW') is not False
                or entry.get('Type') != 'bind'):
            missing.add('readonly_snapshot_mount')
    if workspace_dir is None:
        if len(bind_mounts) != len(expected_bind):
            extra_mounts = True
    else:
        expected_work = [entry for entry in bind_mounts
                         if entry.get('Destination') == '/work']
        if len(expected_work) != 1:
            missing.add('writable_workspace_mount')
        else:
            entry = expected_work[0]
            if (expected_workspace is None
                    or entry.get('Source') != expected_workspace
                    or entry.get('RW') is not True
                    or entry.get('Type') != 'bind'):
                missing.add('writable_workspace_mount')
        if len(bind_mounts) != len(expected_bind) + len(expected_work):
            extra_mounts = True

    binds = host.get('Binds')
    if 'Binds' not in host or not (binds is None or (
            isinstance(binds, list) and all(isinstance(item, str) for item in binds))):
        missing.add('no_host_binds')
    elif binds:
        allowed_bind = [f'{expected_snapshot}:/src:ro'] if expected_snapshot else []
        if binds != allowed_bind:
            missing.add('no_host_binds')
        for item in binds:
            source_part = item.split(':', 1)[0]
            if suspicious(source_part) or 'docker.sock' in item:
                socket_path = True
    if extra_mounts:
        missing.add('no_extra_mounts')
    if socket_path:
        missing.add('no_docker_socket')

    tmpfs = host.get('Tmpfs')
    if not isinstance(tmpfs, Mapping):
        missing.add('tmpfs_tmp_bounded')
        if workspace_dir is None:
            missing.add('tmpfs_work_bounded')
    else:
        try:
            tmp_bytes, work_bytes = _tmpfs_allocations(limits)
        except ExecutorError:
            missing.add('tmpfs_total_bounded')
            tmp_bytes = work_bytes = None
        extra_keys = set(tmpfs) - {'/tmp', '/work'}
        if workspace_dir is not None:
            # A recipe phase binds one controller-owned writable /work
            # workspace; a per-container tmpfs there would be a fresh,
            # non-shared build directory and is rejected.
            if '/work' in tmpfs:
                missing.add('workspace_not_tmpfs')
                extra_keys.discard('/work')
        if extra_keys:
            missing.add('tmpfs_extra_mounts')
        tmp_spec = _parse_tmpfs_options(tmpfs.get('/tmp'))
        if (not isinstance(tmpfs.get('/tmp'), str)
                or 'size' not in tmpfs.get('/tmp', '')
                or 'size=0' in tmpfs.get('/tmp', '').split(',')):
            missing.add('tmpfs_tmp_bounded')
        # Parse again to validate exact bounded values and mount options.
        if tmp_spec is None:
            missing.add('tmpfs_tmp_bounded')
        else:
            size = tmp_spec.get('size')
            if (tmp_bytes is None or not isinstance(size, str)
                    or _SIZE_RE.fullmatch(size) is None
                    or int(size) != tmp_bytes):
                missing.add('tmpfs_tmp_bounded')
            for flag in ('rw', 'nosuid', 'nodev'):
                if flag not in tmp_spec:
                    missing.add('tmpfs_tmp_bounded')
            for forbidden in ('ro', 'suid', 'dev', 'exec'):
                if forbidden in tmp_spec:
                    missing.add('tmpfs_tmp_bounded')
            if 'noexec' not in tmp_spec:
                missing.add('tmpfs_noexec_tmp')
        if workspace_dir is None:
            work_spec = _parse_tmpfs_options(tmpfs.get('/work'))
            if work_spec is None:
                missing.add('tmpfs_work_bounded')
            else:
                size = work_spec.get('size')
                if (work_bytes is None or not isinstance(size, str)
                        or _SIZE_RE.fullmatch(size) is None
                        or int(size) != work_bytes):
                    missing.add('tmpfs_work_bounded')
                for flag in ('rw', 'nosuid', 'nodev'):
                    if flag not in work_spec:
                        missing.add('tmpfs_work_bounded')
                for forbidden in ('ro', 'suid', 'dev', 'noexec'):
                    if forbidden in work_spec:
                        missing.add('tmpfs_work_bounded')
                if work_spec.get('mode') not in (None, '0700', '700'):
                    missing.add('tmpfs_work_bounded')
                if str(work_spec.get('uid')) != str(uid) or str(work_spec.get('gid')) != str(gid):
                    missing.add('tmpfs_work_bounded')
        total = 0
        destinations = (('/tmp', '/work') if workspace_dir is None
                        else ('/tmp',))
        for destination in destinations:
            parsed = _parse_tmpfs_options(tmpfs.get(destination))
            if parsed is None:
                continue
            size = parsed.get('size')
            if isinstance(size, str) and _SIZE_RE.fullmatch(size):
                total += int(size)
        if workspace_dir is not None and capacity_limit_bytes is not None:
            total += capacity_limit_bytes
        if total <= 0 or total > limits.temp_disk_bytes:
            missing.add('tmpfs_total_bounded')

    require(host, 'PidsLimit',
            lambda value: (_strict_positive_int(value)
                           and value <= limits.max_processes),
            'pids_limit')
    require(host, 'Memory',
            lambda value: (_strict_positive_int(value)
                           and value <= limits.memory_bytes),
            'memory_limit')
    require(host, 'MemorySwap',
            lambda value: value == limits.memory_bytes,
            'memory_swap_limit')

    def cpu_bounded(value):
        return _strict_positive_int(value) and value == limits.cpu_count * 1_000_000_000

    nano = host.get('NanoCpus')
    quota = host.get('CpuQuota')
    period = host.get('CpuPeriod')
    quota_ok = (_strict_positive_int(quota) and _strict_positive_int(period)
                and period == 100000 and quota == limits.cpu_count * period)
    if not (cpu_bounded(nano) or (('NanoCpus' not in host or nano in (0, None)) and quota_ok)):
        missing.add('cpu_limit')
    return tuple(sorted(missing))


class DockerExecutor(Executor):
    """Real adapter shape; all Docker interaction goes through ``runner``."""

    backend = BACKEND
    synthetic = False

    def __init__(self, *, runner=None, command=DEFAULT_FIXED_COMMAND,
                 executable=DOCKER_EXECUTABLE, uid=CONTAINER_UID,
                 gid=CONTAINER_GID, owner_token=None,
                 min_server_version=MIN_SERVER_VERSION,
                 control_timeout=DEFAULT_CONTROL_TIMEOUT,
                 probe_timeout=DEFAULT_PROBE_TIMEOUT, clock=None,
                 workspace_capacity=None):
        if (not isinstance(executable, str) or not executable
                or '\x00' in executable or '\n' in executable
                or not (executable == DOCKER_EXECUTABLE
                        or (executable.startswith('/')
                            and os.path.basename(executable) == DOCKER_EXECUTABLE
                            and '..' not in executable.split('/')))):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'docker executable must be the fixed docker binary')
        if runner is None:
            runner = SubprocessRunner(executable=executable)
        if not callable(getattr(runner, 'run', None)):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'runner must provide run(argv, timeout=...)')
        shell_syntax = ('\x00', '\n', '\r', '\t', ' ', ';', '&', '|', '`', '$(')
        if (not isinstance(command, (list, tuple))
                or isinstance(command, (str, bytes, bytearray)) or not command
                or any(not isinstance(item, str) or not item
                       or any(marker in item for marker in shell_syntax)
                       for item in command)):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'fixed container command must be an argument tuple')
        for value in (uid, gid):
            if type(value) is not int or value <= 0 or value > 2 ** 31 - 1:
                raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                    'container user must be a non-root id')
        if owner_token is None:
            owner_token = 'owner-' + secrets.token_hex(16)
        if (not isinstance(owner_token, str)
                or _LABEL_OWNER_RE.fullmatch(owner_token) is None):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'owner token is invalid')
        if (not isinstance(min_server_version, tuple)
                or len(min_server_version) != 3
                or any(type(item) is not int or item < 0 for item in min_server_version)):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'minimum server version is invalid')
        for value in (control_timeout, probe_timeout):
            if type(value) is not int or value < 1:
                raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                    'runner timeout must be a positive integer')
        self._runner = runner
        self._real_runner = type(runner) is SubprocessRunner
        self._docker = executable
        self._command = tuple(command)
        self._uid = uid
        self._gid = gid
        self.owner_token = owner_token
        self._min_version = min_server_version
        self._control_timeout = control_timeout
        self._probe_timeout = probe_timeout
        if clock is not None and not callable(clock):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'trusted clock must be callable or omitted')
        self._clock = clock
        if workspace_capacity is not None and not callable(workspace_capacity):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'workspace capacity provider must be callable or omitted')
        self._workspace_capacity = workspace_capacity
        self._jobs = {}
        self._lock = threading.RLock()
        self._attempt_callback = None

    def set_attempt_callback(self, callback):
        """Install a trusted controller callback for durable ownership logging."""
        if callback is not None and not callable(callback):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'attempt callback must be callable')
        self._attempt_callback = callback

    def set_clock(self, clock):
        """Install the controller's trusted clock for lifecycle boundary checks."""
        if not callable(clock):
            raise ExecutorError('INVALID_BACKEND_CONFIGURATION',
                                'trusted clock must be callable')
        self._clock = clock

    def _verify_workspace_capacity(self, workspace, limits):
        """Require a trusted backend claim bound to this workspace inode."""
        if not callable(self._workspace_capacity):
            raise ExecutorError(
                'WORKSPACE_CAPACITY_UNVERIFIED',
                'shared workspace has no trusted capacity provider')
        try:
            claim = self._workspace_capacity(
                workspace=dict(workspace), limits=limits)
        except ExecutorError:
            raise
        except Exception:
            claim = None
        if not isinstance(claim, Mapping) or claim.get('verified') is not True:
            raise ExecutorError(
                'WORKSPACE_CAPACITY_UNVERIFIED',
                'shared workspace capacity is not verified')
        limit_bytes = claim.get('limit_bytes')
        if (type(limit_bytes) is not int or limit_bytes < 1
                or limit_bytes > 2 ** 63 - 1):
            raise ExecutorError(
                'WORKSPACE_CAPACITY_UNVERIFIED',
                'shared workspace capacity limit is invalid')
        if (claim.get('workspace') != workspace.get('path')
                or claim.get('dev') != workspace.get('dev')
                or claim.get('ino') != workspace.get('ino')
                or claim.get('mount_type') != 'bind'):
            raise ExecutorError(
                'WORKSPACE_CAPACITY_UNVERIFIED',
                'shared workspace capacity identity does not match')
        try:
            tmp_bytes, _derived_work = _tmpfs_allocations(limits)
        except ExecutorError:
            raise
        if tmp_bytes + limit_bytes > limits.temp_disk_bytes:
            raise ExecutorError(
                'WORKSPACE_CAPACITY_EXCEEDS_LIMIT',
                'shared workspace plus temporary disk exceeds the limit')
        return {
            'verified': True, 'limit_bytes': limit_bytes,
            'workspace': workspace['path'], 'dev': workspace['dev'],
            'ino': workspace['ino'], 'mount_type': 'bind',
        }

    def _revalidate_workspace_capacity(self, record):
        """Recheck the trusted provider before every create/start boundary."""
        if record.get('workspace_dir') is None:
            return None
        try:
            workspace = _workspace.validate_mount_identity(
                record['workspace_dir'], plan_id=record['plan'].plan_id,
                run_id=record['plan'].run_id, owner_token=self.owner_token)
            current = self._verify_workspace_capacity(workspace, record['limits'])
        except ExecutorError:
            raise
        except Exception:
            raise ExecutorError(
                'WORKSPACE_CAPACITY_UNVERIFIED',
                'shared workspace capacity is no longer verified') from None
        if current != record.get('workspace_capacity'):
            raise ExecutorError(
                'WORKSPACE_CAPACITY_CHANGED',
                'shared workspace capacity changed after preparation')
        return current

    def _capacity_no_container_locked(self, record, code):
        record['state'] = 'BLOCKED'
        record['outcome'] = 'BLOCKED'
        record['outcome_code'] = code
        record['exit_code'] = None
        record['cleanup'] = 'NOT_APPLICABLE'
        record['cleanup_code'] = None
        record['resource_id'] = None
        record['owned_ids'] = []
        record['remaining'] = []
        record['started'] = False
        return self._result(
            'BLOCKED', code=code, ok=False, outcome='BLOCKED',
            outcome_code=code, exit_code=None, started=False,
            job_id=record['job_id'], resource_ids=[], remaining=[],
            cleanup='NOT_APPLICABLE')

    def _read_trusted_time(self):
        if not callable(self._clock):
            return None
        try:
            reading = self._clock()
        except Exception:
            return None
        if type(reading) is not int or reading < 0 or reading > 2 ** 63 - 1:
            return None
        return reading

    def _new_clock_state(self, timeout, deadline=None, highwater=None):
        if self._clock is None:
            return None
        if deadline is not None or highwater is not None:
            if (type(deadline) is not int or deadline < 0
                    or type(highwater) is not int or highwater < 0
                    or deadline < highwater):
                return {'unavailable': True, 'deadline': 0, 'highwater': 0}
            return {'unavailable': False, 'deadline': deadline,
                    'highwater': highwater}
        initial = self._read_trusted_time()
        if initial is None:
            return {'unavailable': True, 'deadline': 0, 'highwater': 0}
        return {'unavailable': False, 'deadline': initial + timeout,
                'highwater': initial}

    def _clock_boundary(self, state):
        """Return (OK|EXPIRED|UNAVAILABLE|UNTRACKED, remaining seconds)."""
        if state is None:
            return 'UNTRACKED', None
        if state.get('unavailable'):
            return 'UNAVAILABLE', None
        reading = self._read_trusted_time()
        if reading is None:
            return 'UNAVAILABLE', None
        if reading < state['highwater']:
            reading = state['highwater']
        else:
            state['highwater'] = reading
        remaining = state['deadline'] - reading
        if remaining < 1:
            return 'EXPIRED', remaining
        return 'OK', remaining

    def _clock_no_container_locked(self, record, boundary):
        status = 'TIMEOUT' if boundary == 'EXPIRED' else 'BLOCKED'
        code = 'TIMEOUT' if boundary == 'EXPIRED' else 'CLOCK_UNAVAILABLE'
        record['state'] = status
        record['outcome'] = status
        record['outcome_code'] = code
        record['exit_code'] = None
        record['cleanup'] = 'NOT_APPLICABLE'
        record['cleanup_code'] = None
        record['resource_id'] = None
        record['owned_ids'] = []
        record['remaining'] = []
        record['started'] = False
        return self._result(
            status, code=code, ok=False, outcome=status, outcome_code=code,
            exit_code=None, started=False, job_id=record['job_id'],
            resource_ids=[], remaining=[], cleanup='NOT_APPLICABLE')

    @property
    def is_real_runner(self):
        """True only when using the real argv-only subprocess runner."""
        return self._real_runner

    # ------------------------------------------------------------------
    # Result and runner plumbing
    # ------------------------------------------------------------------
    def _result(self, status, **kwargs):
        enforcement = kwargs.pop('enforcement', NOT_VERIFIED_ENFORCEMENT)
        result = result_template(backend=self.backend, synthetic=False,
                                 status=status, enforcement=enforcement, **kwargs)
        result['simulated'] = not self._real_runner
        result['executed_real'] = bool(
            result.get('started') and self._real_runner and not result.get('simulated'))
        return result

    def _blocked(self, code, *, job_id=None, **extra):
        return self._result('BLOCKED', code=code, ok=False, job_id=job_id,
                            cleanup='NOT_APPLICABLE', **extra)

    def _invoke(self, argv, timeout):
        """Return ('ok', CommandResult) | ('timeout', None) | ('error', None)."""
        argv = tuple(argv)
        try:
            self._verify_argv(argv)
            outcome = self._runner.run(argv, timeout=timeout)
        except RunnerTimeout:
            return 'timeout', None
        except ExecutorError:
            raise
        except Exception:
            return 'error', None
        if not isinstance(outcome, CommandResult):
            return 'error', None
        if type(outcome.returncode) is not int:
            return 'error', None
        return 'ok', outcome

    def _verify_argv(self, argv):
        if not argv or argv[0] != self._docker:
            raise ExecutorError('UNSAFE_COMMAND', 'docker command is not allowed')
        rest = argv[1:]
        for prefix, operation in _OPERATION_BY_PREFIX.items():
            if rest[:len(prefix)] == prefix:
                if operation not in _ALLOWED_OPERATIONS:
                    break
                return operation
        raise ExecutorError('UNSAFE_COMMAND', 'docker command is not allowed')

    @staticmethod
    def _stdout(result):
        if result.returncode != 0:
            return None
        text = _text(result.stdout)
        if text is None:
            return None
        if len(text.encode('utf-8', errors='replace')) > MAX_RUNNER_OUTPUT_BYTES:
            return None
        return text

    @staticmethod
    def _json_document(result):
        text = DockerExecutor._stdout(result)
        if text is None:
            return None
        try:
            document = json.loads(text)
        except (ValueError, TypeError, RecursionError, MemoryError):
            return None
        return document if isinstance(document, Mapping) else None

    def _inspect_container(self, target, timeout=None):
        if not isinstance(target, str) or not target:
            return 'error', None
        if not (_HEX64_RE.fullmatch(target) is not None
                or re.fullmatch(r'rtc-[0-9a-f]{32}', target) is not None):
            return 'error', None
        timeout = self._control_timeout if timeout is None else timeout
        kind, result = self._invoke(
            (self._docker, 'inspect', '--type', 'container', '--format',
             '{{json .}}', target), timeout)
        if kind != 'ok':
            return 'error', None
        if result.returncode != 0:
            if _raw_stderr_has_missing(result.stderr):
                return 'missing', None
            return 'error', None
        document = self._json_document(result)
        if document is None:
            return 'error', None
        return 'ok', document

    # ------------------------------------------------------------------
    # probe
    # ------------------------------------------------------------------
    def _probe_capabilities(self):
        caps = {
            'verified': False, 'daemon': False, 'server_version': None,
            'api_version': None, 'os': None, 'architecture': None,
            'rootless': None, 'user_namespace_isolation': None,
            'cgroup_version': None, 'seccomp_profile': None,
            'runtimes': [], 'runtime': None,
            'observed_capacity': None,
        }
        kind, result = self._invoke(
            (self._docker, 'version', '--format', '{{json .}}'),
            self._probe_timeout)
        if kind != 'ok' or result.returncode != 0:
            return caps, 'DOCKER_UNAVAILABLE'
        version_doc = self._json_document(result)
        if version_doc is None:
            return caps, 'DOCKER_PROTOCOL_ERROR'
        server = version_doc.get('Server')
        if not isinstance(server, Mapping):
            return caps, 'DOCKER_UNAVAILABLE'
        caps['daemon'] = True
        version = server.get('Version')
        parsed = _parse_version(version)
        if parsed is None:
            return caps, 'DOCKER_VERSION_UNSUPPORTED'
        caps['server_version'] = version
        api_version = server.get('ApiVersion')
        caps['api_version'] = api_version if isinstance(api_version, str) else None
        if parsed < self._min_version:
            return caps, 'DOCKER_VERSION_UNSUPPORTED'
        server_os = server.get('Os')
        server_os = server_os.strip().lower() if isinstance(server_os, str) else None
        caps['os'] = server_os
        if server_os != 'linux':
            return caps, 'DOCKER_PLATFORM_UNSUPPORTED'
        server_arch = _normalize_architecture(server.get('Arch'))
        if isinstance(server.get('Arch'), str) and server.get('Arch').strip() and server_arch is None:
            return caps, 'DOCKER_PLATFORM_UNSUPPORTED'

        kind, result = self._invoke(
            (self._docker, 'info', '--format', '{{json .}}'),
            self._probe_timeout)
        if kind != 'ok' or result.returncode != 0:
            return caps, 'DOCKER_UNAVAILABLE'
        info = self._json_document(result)
        if info is None:
            return caps, 'DOCKER_PROTOCOL_ERROR'
        os_type = info.get('OSType')
        os_type = os_type.strip().lower() if isinstance(os_type, str) else None
        raw_info_arch = info.get('Architecture')
        if os_type != 'linux':
            caps['os'] = os_type
            return caps, 'DOCKER_PLATFORM_UNSUPPORTED'
        if isinstance(raw_info_arch, str) and raw_info_arch.strip():
            info_arch = _normalize_architecture(raw_info_arch)
            if info_arch is None:
                return caps, 'DOCKER_PLATFORM_UNSUPPORTED'
        else:
            info_arch = server_arch
        architecture = info_arch
        caps['architecture'] = architecture
        if architecture is None or (server_arch is not None and info_arch != server_arch):
            return caps, 'DOCKER_PLATFORM_UNSUPPORTED'

        cgroup = info.get('CgroupVersion')
        if isinstance(cgroup, int) and not isinstance(cgroup, bool):
            cgroup = str(cgroup)
        caps['cgroup_version'] = cgroup if isinstance(cgroup, str) else None
        if caps['cgroup_version'] != '2':
            return caps, 'CGROUP_UNVERIFIED'

        security = info.get('SecurityOptions')
        if not isinstance(security, list) or any(
                not isinstance(item, str) for item in security):
            return caps, 'DOCKER_ISOLATION_UNVERIFIED'
        lowered = [item.strip().lower() for item in security]
        rootless = any('rootless' in item for item in lowered)
        userns = any(('userns' in item or 'user namespace' in item)
                     for item in lowered)
        caps['rootless'] = rootless
        caps['user_namespace_isolation'] = rootless or userns
        if not (rootless or userns):
            return caps, 'DOCKER_ISOLATION_UNVERIFIED'

        seccomp_profiles = []
        for item in lowered:
            if 'seccomp' not in item:
                continue
            if 'unconfined' in item:
                return caps, 'SECCOMP_UNVERIFIED'
            seccomp_profiles.append(item)
        if not any(('profile=builtin' in item or 'profile=default' in item)
                   for item in seccomp_profiles):
            return caps, 'SECCOMP_UNVERIFIED'
        caps['seccomp_profile'] = 'builtin'

        runtimes = info.get('Runtimes')
        if not isinstance(runtimes, Mapping) or 'runc' not in runtimes:
            return caps, 'DOCKER_RUNTIME_UNVERIFIED'
        caps['runtimes'] = sorted(str(name) for name in runtimes)
        caps['runtime'] = 'runc'

        cpu_count = info.get('NCPU')
        memory_bytes = info.get('MemTotal')
        if not _strict_positive_int(cpu_count) or not _strict_positive_int(memory_bytes):
            return caps, 'HOST_CAPACITY_UNVERIFIED'
        caps['observed_capacity'] = {
            'cpu_count': cpu_count, 'memory_bytes': memory_bytes,
        }
        caps['verified'] = True
        return caps, None

    def probe(self):
        try:
            caps, code = self._probe_capabilities()
        except Exception:
            caps = {'verified': False}
            code = 'DOCKER_UNAVAILABLE'
        if code is not None:
            return self._result('BLOCKED', code=code, ok=False,
                                cleanup='NOT_APPLICABLE', capabilities=caps)
        return self._result('READY', code=None, ok=True,
                            cleanup='NOT_APPLICABLE', capabilities=caps)

    # ------------------------------------------------------------------
    # prepare
    # ------------------------------------------------------------------
    def _build_create_argv(self, plan, limits, snapshot_dir, job_id, job_name,
                           *, command=None, workspace_dir=None,
                           workspace_limit_bytes=None):
        tmp_bytes, work_bytes = _tmpfs_allocations(limits)
        if workspace_dir is not None:
            if (type(workspace_limit_bytes) is not int
                    or workspace_limit_bytes < 1):
                raise ExecutorError(
                    'WORKSPACE_CAPACITY_UNVERIFIED',
                    'shared workspace capacity is not verified')
            if tmp_bytes + workspace_limit_bytes > limits.temp_disk_bytes:
                raise ExecutorError(
                    'WORKSPACE_CAPACITY_EXCEEDS_LIMIT',
                    'shared workspace plus temporary disk exceeds the limit')
        tmpfs_tmp = (f'rw,nosuid,nodev,noexec,size={tmp_bytes},mode=1777')
        tmpfs_work = (f'rw,nosuid,nodev,size={work_bytes},mode=0700,'
                      f'uid={self._uid},gid={self._gid}')
        mount = (f'type=bind,source={snapshot_dir},target=/src,readonly')
        fixed_command = self._command if command is None else tuple(command)
        argv = [
            self._docker, 'create',
            '--pull=never',
            f'--name={job_name}',
            '--read-only',
            f'--user={self._uid}:{self._gid}',
            '--cap-drop=ALL',
            '--security-opt=no-new-privileges:true',
            '--network=none',
            '--ipc=none',
            '--cgroupns=private',
            '--runtime=runc',
            f'--pids-limit={limits.max_processes}',
            f'--memory={limits.memory_bytes}',
            f'--memory-swap={limits.memory_bytes}',
            f'--cpus={limits.cpu_count}',
            '--tmpfs', f'/tmp:{tmpfs_tmp}',
        ]
        if workspace_dir is None:
            argv.extend(['--tmpfs', f'/work:{tmpfs_work}', '--mount', mount])
        else:
            # Recipe phases mount one controller-created, marked, locked
            # build workspace read-write at /work.  No caller-supplied host
            # path is accepted: workspace_dir was verified via its private
            # marker before this argv is built.
            argv.extend([
                '--mount',
                f'type=bind,source={workspace_dir},target=/work',
                '--mount', mount,
            ])
        argv.extend([
            '--workdir=/work',
            '--log-driver=none',
            '--label', f'{LABEL_MANAGED}=true',
            '--label', f'{LABEL_OWNER}={self.owner_token}',
            '--label', f'{LABEL_JOB}={job_id}',
            '--label', f'{LABEL_PLAN}={plan.plan_id}',
            plan.image_digest,
        ])
        argv.extend(fixed_command)
        return tuple(argv)

    def _verify_local_image(self, plan):
        kind, result = self._invoke(
            (self._docker, 'image', 'inspect', '--format', '{{json .}}',
             plan.image_digest), self._control_timeout)
        if kind == 'timeout':
            raise ExecutorError('IMAGE_INSPECT_FAILED', 'local image inspection timed out')
        if kind != 'ok' or result.returncode != 0:
            raise ExecutorError('IMAGE_NOT_AVAILABLE', 'approved local image is not available')
        document = self._json_document(result)
        if document is None:
            raise ExecutorError('IMAGE_INSPECT_FAILED', 'local image inspection returned invalid data')
        image_id = document.get('Id')
        digests = []
        if isinstance(image_id, str):
            digests.append(image_id)
        repo_digests = document.get('RepoDigests')
        if isinstance(repo_digests, list):
            for item in repo_digests:
                if isinstance(item, str) and '@' in item:
                    digests.append(item.rsplit('@', 1)[1])
        if plan.image_digest not in digests:
            raise ExecutorError('IMAGE_DIGEST_MISMATCH', 'local image digest does not match the approved plan')
        image_os = document.get('Os')
        image_arch = _normalize_architecture(document.get('Architecture'))
        if (image_os != plan.platform_os
                or image_arch != plan.platform_architecture):
            raise ExecutorError('IMAGE_PLATFORM_MISMATCH', 'local image platform does not match the plan')
        return document

    def prepare(self, plan, *, snapshot_dir, limits):
        frozen = self.require_plan(plan)
        resolved = self.require_limits(limits)
        requested = {
            'cpu_count': frozen.cpu_count,
            'memory_bytes': frozen.memory_bytes,
            'max_duration_seconds': frozen.max_duration_seconds,
            'build_retries': frozen.build_retries,
            'test_retries': frozen.test_retries,
        }
        for key, value in requested.items():
            if getattr(resolved, key) > value:
                raise ExecutorError('INVALID_LIMITS', 'effective limits cannot exceed the approved plan')
        _tmpfs_allocations(resolved)
        try:
            manifest = source_snapshot.verify_snapshot(
                snapshot_dir, expected_source_sha256=frozen.source_sha256)
        except source_snapshot.SnapshotError as exc:
            code = exc.code if isinstance(exc.code, str) and re.fullmatch(
                r'[A-Z][A-Z0-9_]+', exc.code) else 'SNAPSHOT_INVALID'
            raise ExecutorError(code, 'source snapshot verification failed') from None
        except Exception:
            raise ExecutorError('SNAPSHOT_INVALID', 'source snapshot verification failed') from None
        if manifest.get('source_sha256') != frozen.source_sha256:
            raise ExecutorError('SNAPSHOT_INVALID', 'source snapshot digest does not match the plan')
        verified_path = _safe_snapshot_path(snapshot_dir)
        self._verify_local_image(frozen)
        job_id = new_job_id()
        job_name = 'rtc-' + job_id[4:]
        create_argv = self._build_create_argv(
            frozen, resolved, verified_path, job_id, job_name)
        prepared = PreparedJob(
            backend=self.backend, synthetic=False, job_id=job_id,
            plan_id=frozen.plan_id, image_digest=frozen.image_digest,
            snapshot_dir=verified_path, limits=resolved,
            owner_token=self.owner_token, container_name=job_name,
            create_argv=create_argv, fixed_command=self._command)
        with self._lock:
            self._jobs[job_id] = {
                'job_id': job_id, 'plan': frozen, 'limits': resolved,
                'name': job_name, 'prepared': prepared,
                'resource_id': None, 'verified': False,
                'isolation_verified': False, 'pending_name': None,
                'owned_ids': [], 'remaining': [],
                'state': 'PREPARED', 'started': False,
                'cancel_requested': False, 'cleanup': 'NOT_APPLICABLE',
                'cleanup_code': None, 'outcome': None, 'outcome_code': None,
                'exit_code': None, 'kill_pending': False,
                'lock': threading.RLock(),
            }
        return prepared

    # ------------------------------------------------------------------
    # recipe-aware phase preparation / execution (Task 6)
    # ------------------------------------------------------------------
    def _verify_snapshot_for_recipe(self, frozen, snapshot_dir):
        try:
            manifest = source_snapshot.verify_snapshot(
                snapshot_dir, expected_source_sha256=frozen.source_sha256)
        except source_snapshot.SnapshotError as exc:
            code = exc.code if isinstance(exc.code, str) and re.fullmatch(
                r'[A-Z][A-Z0-9_]+', exc.code) else 'SNAPSHOT_INVALID'
            raise ExecutorError(code, 'source snapshot verification failed') from None
        except Exception:
            raise ExecutorError('SNAPSHOT_INVALID',
                                'source snapshot verification failed') from None
        if manifest.get('source_sha256') != frozen.source_sha256:
            raise ExecutorError('SNAPSHOT_INVALID',
                                'source snapshot digest does not match the plan')
        return _safe_snapshot_path(snapshot_dir)

    def prepare_recipe(self, plan, *, snapshot_dir, limits, recipe, phase,
                       workspace_dir):
        """Prepare one trusted recipe phase (build or test) for execution.

        ``recipe`` is a controller-owned :class:`recipes.Recipe`; its fixed
        argv steps are never derived from project data or caller strings.
        ``workspace_dir`` must be a locked, marked controller workspace; it
        is bind-mounted read-write at ``/work`` and shared by every step
        container of this phase (and the later test phase).
        """
        frozen = self.require_plan(plan)
        resolved = self.require_limits(limits)
        if type(recipe) is not _recipes.Recipe:
            raise ExecutorError('INVALID_RECIPE', 'recipe must be controller-owned')
        if recipe.recipe_id != frozen.recipe_id:
            raise ExecutorError('INVALID_RECIPE',
                                'recipe does not match the immutable plan')
        if (frozen.platform_os, frozen.platform_architecture) not in recipe.platforms:
            raise ExecutorError('RECIPE_PLATFORM_UNAVAILABLE',
                                'recipe does not support the plan platform')
        if frozen.profiles[0] not in recipe.profiles:
            raise ExecutorError('PROFILE_NOT_APPROVED',
                                'recipe does not support the selected profile')
        if phase not in ('build', 'test'):
            raise ExecutorError('UNSUPPORTED_PHASE', 'unsupported recipe phase')
        try:
            steps = recipe.commands_for(phase, list(frozen.test_ids))
        except _recipes.RecipeError as exc:
            raise ExecutorError(exc.code, exc.message) from None
        if not steps:
            raise ExecutorError('INVALID_RECIPE', 'recipe phase has no fixed steps')
        requested = {
            'cpu_count': frozen.cpu_count,
            'memory_bytes': frozen.memory_bytes,
            'max_duration_seconds': frozen.max_duration_seconds,
            'build_retries': frozen.build_retries,
            'test_retries': frozen.test_retries,
        }
        for key, value in requested.items():
            if getattr(resolved, key) > value:
                raise ExecutorError('INVALID_LIMITS',
                                    'effective limits cannot exceed the approved plan')
        _tmpfs_allocations(resolved)
        verified_snapshot = self._verify_snapshot_for_recipe(frozen, snapshot_dir)
        try:
            workspace_identity = _workspace.validate_mount_identity(
                workspace_dir, plan_id=frozen.plan_id, run_id=frozen.run_id,
                owner_token=self.owner_token)
        except _workspace.WorkspaceError as exc:
            raise ExecutorError(
                exc.code if re.fullmatch(r'[A-Z][A-Z0-9_]+', exc.code)
                else 'WORKSPACE_UNSAFE',
                'controller build workspace is not valid') from None
        verified_workspace = workspace_identity['path']
        capacity = self._verify_workspace_capacity(
            workspace_identity, resolved)
        self._verify_local_image(frozen)
        job_id = new_job_id()
        job_name = 'rtc-' + job_id[4:]
        create_argv = self._build_create_argv(
            frozen, resolved, verified_snapshot, job_id, job_name,
            command=steps[0], workspace_dir=verified_workspace,
            workspace_limit_bytes=capacity['limit_bytes'])
        prepared = PreparedJob(
            backend=self.backend, synthetic=False, job_id=job_id,
            plan_id=frozen.plan_id, image_digest=frozen.image_digest,
            snapshot_dir=verified_snapshot, limits=resolved,
            owner_token=self.owner_token, container_name=job_name,
            create_argv=create_argv, fixed_command=steps[0],
            steps=tuple(steps), phase=phase, workspace_dir=verified_workspace)
        with self._lock:
            self._jobs[job_id] = {
                'job_id': job_id, 'plan': frozen, 'limits': resolved,
                'name': job_name, 'prepared': prepared,
                'resource_id': None, 'verified': False,
                'isolation_verified': False, 'pending_name': None,
                'owned_ids': [], 'remaining': [],
                'state': 'PREPARED', 'started': False,
                'cancel_requested': False, 'cleanup': 'NOT_APPLICABLE',
                'cleanup_code': None, 'outcome': None, 'outcome_code': None,
                'exit_code': None, 'kill_pending': False,
                'lock': threading.RLock(),
                'recipe': True, 'recipe_phase': phase,
                'recipe_steps': tuple(steps), 'recipe_state': 'PREPARED',
                'recipe_commands': [], 'workspace_dir': verified_workspace,
                'workspace_capacity': capacity,
                'workspace_limit_bytes': capacity['limit_bytes'],
            }
        return prepared

    def _run_recipe(self, job, timeout, record=None, clock_state=None):
        """Execute every fixed step of one phase in its own isolated container.

        Each step reuses the existing single-container fail-closed lifecycle
        (create -> ownership/isolation inspect -> start -> wait -> owned
        removal) while sharing the verified controller workspace at /work.
        A failed, blocked, timed-out or cancelled step stops the phase; later
        steps are recorded as NOT_RUN.  Cancellation intent is phase-level
        state and is preserved across step transitions.  Phase commands,
        per-step status, exit_code and cleanup are returned in ``commands``.
        """
        if record is None:
            with self._lock:
                record = self._jobs.get(job.job_id)
        if record is None:
            raise ExecutorError('INVALID_PREPARED_JOB',
                                'prepared job is not registered')
        lock = record['lock']
        with lock:
            registered = record.get('prepared')
            if registered is not job:
                raise ExecutorError('INVALID_PREPARED_JOB',
                                    'prepared job is not registered')
            if record.get('recipe_state') != 'PREPARED':
                raise ExecutorError('INVALID_PREPARED_JOB',
                                    'prepared job was already run')
            canceled_before_start = bool(record.get('cancel_requested'))
            if (record['state'] == 'CANCELED'
                    and not canceled_before_start) or record['state'] not in (
                        'PREPARED', 'CANCELED'):
                raise ExecutorError('INVALID_PREPARED_JOB',
                                    'prepared job was already run')
            steps = tuple(registered.steps)
            record['recipe_state'] = 'RUNNING'
            record['recipe_enforcement_verified'] = False
            record['recipe_started'] = False
            if canceled_before_start:
                record['recipe_state'] = 'DONE'
                record['state'] = 'CANCELED'
                record['outcome'] = 'CANCELED'
                record['outcome_code'] = 'CANCELED'
                record['exit_code'] = None
                record['cleanup'] = 'CLEAN'
                record['cleanup_code'] = None
                record['remaining'] = []
                record['started'] = False
                record['isolation_verified'] = False
        summaries = []
        if canceled_before_start:
            for index, step in enumerate(steps):
                summaries.append({
                    'index': index, 'argv': list(step), 'status': 'NOT_RUN',
                    'code': None, 'exit_code': None,
                    'cleanup': 'NOT_APPLICABLE', 'started': False,
                    'ok': False,
                })
            with lock:
                record['recipe_commands'] = [dict(item) for item in summaries]
            return self._result(
                'CANCELED', code='CANCELED', ok=True, outcome='CANCELED',
                outcome_code='CANCELED', exit_code=None, started=False,
                job_id=job.job_id, resource_ids=[], remaining=[],
                cleanup='CLEAN',
                enforcement=NOT_VERIFIED_ENFORCEMENT,
                phase=record.get('recipe_phase'), commands=summaries)

        deadline = time.monotonic() + timeout
        overall_status = 'COMPLETED'
        overall_code = None
        overall_outcome = 'COMPLETED'
        overall_outcome_code = None
        overall_exit = None
        overall_cleanup = 'CLEAN'
        any_started = False
        any_attempted = False
        all_verified = True
        resource_ids = []
        remaining = []
        for index, step in enumerate(steps):
            with lock:
                if record['cancel_requested']:
                    overall_status = 'CANCELED'
                    overall_code = 'CANCELED'
                    overall_outcome = 'CANCELED'
                    overall_outcome_code = 'CANCELED'
                    overall_exit = None
                    overall_cleanup = 'CLEAN'
                    break
                remaining_time = int(deadline - time.monotonic())
                if remaining_time < 1:
                    overall_status = 'TIMEOUT'
                    overall_code = 'TIMEOUT'
                    overall_outcome = 'TIMEOUT'
                    overall_outcome_code = 'TIMEOUT'
                    overall_exit = None
                    overall_cleanup = 'CLEAN'
                    break
                # Reset only per-container step fields.  cancel_requested and
                # the verified-enforcement history belong to the whole phase
                # and must survive every step transition so cancellation
                # between steps is never forgotten or overwritten.
                record['state'] = 'PREPARED'
                record['cleanup'] = 'NOT_APPLICABLE'
                record['cleanup_code'] = None
                record['resource_id'] = None
                record['pending_name'] = None
                record['owned_ids'] = []
                record['remaining'] = []
                record['verified'] = False
                record['isolation_verified'] = False
                record['outcome'] = None
                record['outcome_code'] = None
                record['exit_code'] = None
                record['started'] = False
                record['kill_pending'] = False
            step_argv = self._build_create_argv(
                record['plan'], record['limits'], registered.snapshot_dir,
                job.job_id, registered.container_name, command=step,
                workspace_dir=registered.workspace_dir,
                workspace_limit_bytes=record.get('workspace_limit_bytes'))
            step_prepared = PreparedJob(
                backend=self.backend, synthetic=False, job_id=job.job_id,
                plan_id=job.plan_id, image_digest=job.image_digest,
                snapshot_dir=registered.snapshot_dir, limits=registered.limits,
                owner_token=self.owner_token,
                container_name=registered.container_name,
                create_argv=step_argv, fixed_command=step)
            raw = self._run_single(
                step_prepared, remaining_time, record, clock_state)
            if not isinstance(raw, Mapping):
                raw = {
                    'ok': False, 'status': 'EXECUTION_FAILED',
                    'code': 'EXECUTOR_PROTOCOL_ERROR',
                    'outcome': 'EXECUTION_FAILED',
                    'outcome_code': 'EXECUTOR_PROTOCOL_ERROR',
                    'exit_code': None, 'cleanup': 'CLEANUP_PENDING',
                    'started': False,
                }
            if raw.get('step_skipped') is True and raw.get('status') == 'CANCELED':
                # The between-steps handoff was canceled before this step
                # created any container.  Record it as NOT_RUN below.
                overall_status = 'CANCELED'
                overall_code = 'CANCELED'
                overall_outcome = 'CANCELED'
                overall_outcome_code = 'CANCELED'
                overall_exit = None
                overall_cleanup = 'CLEAN'
                break
            status_value = raw.get('status')
            if not isinstance(status_value, str) or re.fullmatch(
                    r'[A-Z][A-Z0-9_]{0,127}', status_value) is None:
                status_value = 'EXECUTION_FAILED'
            raw_code = raw.get('code')
            code_value = (raw_code if isinstance(raw_code, str)
                          and re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}', raw_code)
                          else None)
            raw_outcome = raw.get('outcome')
            outcome_value = (
                raw_outcome if isinstance(raw_outcome, str)
                and re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}', raw_outcome)
                is not None else status_value)
            raw_outcome_code = raw.get('outcome_code')
            if raw_outcome_code is None:
                outcome_code_value = None
            elif (isinstance(raw_outcome_code, str)
                  and re.fullmatch(r'[A-Z][A-Z0-9_]{0,127}',
                                   raw_outcome_code) is not None):
                outcome_code_value = raw_outcome_code
            else:
                outcome_code_value = 'EXECUTOR_ERROR'
            raw_exit = raw.get('exit_code')
            exit_value = (raw_exit if type(raw_exit) is int and raw_exit >= 0
                          else None)
            cleanup_value = raw.get('cleanup')
            if cleanup_value not in ('CLEAN', 'CLEANUP_PENDING', 'NOT_APPLICABLE'):
                cleanup_value = 'CLEANUP_PENDING'
            started = raw.get('started') is True
            any_started = any_started or started
            any_attempted = True
            for rid in raw.get('resource_ids', ()):
                if isinstance(rid, str) and rid not in resource_ids:
                    resource_ids.append(rid)
            for rid in raw.get('remaining_resource_ids', ()):
                if isinstance(rid, str) and rid not in remaining:
                    remaining.append(rid)
            if raw.get('enforcement') != DOCKER_ENFORCEMENT:
                all_verified = False
            summaries.append({
                'index': index,
                'argv': list(step),
                'status': status_value,
                'code': code_value,
                'exit_code': exit_value,
                'cleanup': cleanup_value,
                'started': started,
                'ok': raw.get('ok') is True,
            })
            with lock:
                record['recipe_enforcement_verified'] = bool(
                    any_attempted and all_verified)
                record['recipe_started'] = any_started
            if (status_value == 'COMPLETED' and raw.get('ok') is True
                    and exit_value == 0 and cleanup_value == 'CLEAN'):
                overall_status = 'COMPLETED'
                overall_code = None
                overall_outcome = 'COMPLETED'
                overall_outcome_code = None
                overall_exit = exit_value
                overall_cleanup = 'CLEAN'
                with lock:
                    cancel_after_step = bool(record['cancel_requested'])
                if cancel_after_step:
                    overall_status = 'CANCELED'
                    overall_code = 'CANCELED'
                    overall_outcome = 'CANCELED'
                    overall_outcome_code = 'CANCELED'
                    overall_exit = None
                    overall_cleanup = 'CLEAN'
                    break
                continue
            overall_status = status_value
            overall_code = code_value
            overall_outcome = outcome_value
            overall_outcome_code = outcome_code_value
            overall_exit = exit_value
            overall_cleanup = cleanup_value
            break
        while len(summaries) < len(steps):
            index = len(summaries)
            summaries.append({
                'index': index, 'argv': list(steps[index]),
                'status': 'NOT_RUN', 'code': None, 'exit_code': None,
                'cleanup': 'NOT_APPLICABLE', 'started': False, 'ok': False,
            })
        if any(item['cleanup'] == 'CLEANUP_PENDING' for item in summaries):
            overall_cleanup = 'CLEANUP_PENDING'
        with lock:
            if record['cancel_requested'] and overall_status == 'COMPLETED':
                overall_status = 'CANCELED'
                overall_code = 'CANCELED'
                overall_outcome = 'CANCELED'
                overall_outcome_code = 'CANCELED'
                overall_exit = None
                overall_cleanup = 'CLEAN'
            enforcement = (
                DOCKER_ENFORCEMENT
                if (any_attempted and all_verified
                    and overall_cleanup != 'CLEANUP_PENDING')
                else NOT_VERIFIED_ENFORCEMENT)
            ok = ((overall_status == 'COMPLETED' and overall_code is None
                   and overall_cleanup == 'CLEAN')
                  or (overall_status == 'CANCELED'
                      and overall_cleanup == 'CLEAN'))
            result = self._result(
                overall_status, code=overall_code, ok=ok,
                outcome=overall_outcome,
                outcome_code=overall_outcome_code,
                exit_code=overall_exit, started=any_started,
                job_id=job.job_id, resource_ids=resource_ids,
                remaining=(remaining if overall_cleanup == 'CLEANUP_PENDING'
                           else []),
                cleanup=overall_cleanup, enforcement=enforcement,
                phase=record.get('recipe_phase'), commands=summaries)
            if overall_cleanup == 'CLEANUP_PENDING':
                record['state'] = ('CANCELED_PENDING'
                                   if overall_outcome == 'CANCELED'
                                   else 'CLEANUP_PENDING')
            else:
                record['state'] = overall_status
            record['outcome'] = overall_outcome
            record['outcome_code'] = overall_outcome_code
            record['exit_code'] = overall_exit
            record['cleanup'] = overall_cleanup
            record['cleanup_code'] = (overall_code
                                      if overall_cleanup == 'CLEANUP_PENDING'
                                      else None)
            record['remaining'] = (list(remaining)
                                   if overall_cleanup == 'CLEANUP_PENDING'
                                   else [])
            record['recipe_state'] = 'DONE'
            record['recipe_commands'] = [dict(item) for item in summaries]
            record['started'] = any_started
            record['isolation_verified'] = bool(any_attempted and all_verified)
            record['recipe_enforcement_verified'] = bool(
                any_attempted and all_verified)
            record['recipe_started'] = any_started
        return result

    # ------------------------------------------------------------------
    # cleanup helpers (only ever target verified owned resource ids)
    # ------------------------------------------------------------------
    def _cleanup_record_locked(self, record, *, kill=False):
        """Remove only the job's own recorded container; caller holds job lock."""
        resource_id = record.get('resource_id')
        if (not isinstance(resource_id, str)
                or _HEX64_RE.fullmatch(resource_id) is None
                or resource_id not in record.get('owned_ids', [])):
            pending_name = record.get('pending_name')
            if not isinstance(pending_name, str) or not pending_name:
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_UNVERIFIED'
                return record['cleanup'], record['cleanup_code']
            # An ambiguous create has no id yet.  Only a uniquely named
            # container whose id/name/labels all match this job may be
            # adopted and removed.  A missing inspect result after a timeout
            # is not proof that no container was or will be created.
            kind, document = self._inspect_container(pending_name)
            if kind != 'ok':
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_UNVERIFIED'
                return record['cleanup'], record['cleanup_code']
            candidate = document.get('Id')
            if (not isinstance(candidate, str)
                    or _HEX64_RE.fullmatch(candidate) is None
                    or not _ownership_matches(
                        document, resource_id=candidate,
                        owner_token=self.owner_token, job_id=record['job_id'],
                        plan_id=record['plan'].plan_id,
                        container_name=record['name'])):
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_MISMATCH'
                return record['cleanup'], record['cleanup_code']
            resource_id = candidate
            record['resource_id'] = candidate
            record['owned_ids'] = [candidate]
            record['remaining'] = [candidate]
            record['pending_name'] = None
            record['verified'] = True
        if not record.get('verified'):
            # Re-check a candidate returned by create, but never remove unless
            # every ownership label/name/id matches this controller's record.
            kind, candidate = self._inspect_container(resource_id)
            if kind == 'ok' and not _ownership_matches(
                    candidate, resource_id=resource_id,
                    owner_token=self.owner_token, job_id=record['job_id'],
                    plan_id=record['plan'].plan_id,
                    container_name=record['name']):
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_MISMATCH'
                return record['cleanup'], record['cleanup_code']
            if kind != 'ok':
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_UNVERIFIED'
                return record['cleanup'], record['cleanup_code']
            record['verified'] = True
        if resource_id not in record.get('remaining', []):
            record['cleanup'] = 'CLEAN'
            record['cleanup_code'] = None
            return 'CLEAN', None
        if kill:
            record['kill_pending'] = True
        kind, document = self._inspect_container(resource_id)
        if kind == 'missing':
            record['remaining'] = [item for item in record['remaining'] if item != resource_id]
            record['cleanup'] = 'CLEAN'
            record['cleanup_code'] = None
            record['kill_pending'] = False
            self._record_attempt_identity(record)
            return 'CLEAN', None
        if kind != 'ok' or not _ownership_matches(
                document, resource_id=resource_id,
                owner_token=self.owner_token, job_id=record['job_id'],
                plan_id=record['plan'].plan_id, container_name=record['name']):
            record['cleanup'] = 'CLEANUP_PENDING'
            record['cleanup_code'] = ('OWNERSHIP_MISMATCH' if kind == 'ok'
                                      else 'CLEANUP_FAILED')
            return record['cleanup'], record['cleanup_code']
        if kill or record.get('kill_pending'):
            # Best-effort explicit termination; rm --force below is decisive.
            self._invoke((self._docker, 'kill', '--signal=KILL', resource_id),
                         self._control_timeout)
        kind, result = self._invoke(
            (self._docker, 'rm', '--force', '--volumes', resource_id),
            self._control_timeout)
        if kind == 'ok' and result.returncode == 0:
            record['remaining'] = [item for item in record['remaining'] if item != resource_id]
            record['cleanup'] = 'CLEAN'
            record['cleanup_code'] = None
            record['kill_pending'] = False
            self._record_attempt_identity(record)
            return 'CLEAN', None
        record['cleanup'] = 'CLEANUP_PENDING'
        record['cleanup_code'] = 'CLEANUP_FAILED'
        return record['cleanup'], record['cleanup_code']

    def _finish_with_cleanup(self, record, *, outcome, outcome_code, exit_code,
                             started, kill=False):
        """Finalize a terminal outcome after attempting owned cleanup."""
        cleanup, cleanup_code = self._cleanup_record_locked(record, kill=kill)
        resource_ids = list(record['owned_ids'])
        remaining = list(record['remaining'])
        record['outcome'] = outcome
        record['outcome_code'] = outcome_code
        record['exit_code'] = exit_code
        enforcement = (DOCKER_ENFORCEMENT if record.get('isolation_verified')
                       else NOT_VERIFIED_ENFORCEMENT)
        if cleanup == 'CLEAN':
            record['state'] = outcome
            ok = ((outcome == 'COMPLETED' and outcome_code is None)
                  or outcome == 'CANCELED')
            return self._result(
                outcome, code=outcome_code, ok=ok, outcome=outcome,
                outcome_code=outcome_code, exit_code=exit_code,
                started=started, job_id=record['job_id'],
                resource_ids=resource_ids, remaining=[], cleanup='CLEAN',
                enforcement=enforcement)
        record['state'] = 'CLEANUP_PENDING'
        return self._result(
            'CLEANUP_PENDING', code=cleanup_code, ok=False, outcome=outcome,
            outcome_code=outcome_code, exit_code=exit_code, started=started,
            job_id=record['job_id'], resource_ids=resource_ids,
            remaining=remaining, cleanup='CLEANUP_PENDING',
            enforcement=enforcement)

    def _adopt_created_by_name(self, record):
        """After an ambiguous create, locate only the uniquely named own job."""
        kind, document = self._inspect_container(record['name'])
        if kind != 'ok':
            return None
        candidate = document.get('Id')
        if (not isinstance(candidate, str)
                or _HEX64_RE.fullmatch(candidate) is None
                or not _ownership_matches(
                    document, resource_id=candidate,
                    owner_token=self.owner_token, job_id=record['job_id'],
                    plan_id=record['plan'].plan_id,
                    container_name=record['name'])):
            return None
        return candidate

    def _cancellation_result_locked(self, record):
        """Project the recorded cancellation state into a run result."""
        enforcement = (DOCKER_ENFORCEMENT if record.get('isolation_verified')
                       else NOT_VERIFIED_ENFORCEMENT)
        if record['cleanup'] == 'CLEAN' and record['remaining'] == []:
            record['state'] = 'CANCELED'
            record['outcome'] = 'CANCELED'
            record['outcome_code'] = 'CANCELED'
            return self._result(
                'CANCELED', code='CANCELED', ok=True, outcome='CANCELED',
                outcome_code='CANCELED', started=bool(record['started']),
                job_id=record['job_id'], resource_ids=list(record['owned_ids']),
                remaining=[], cleanup='CLEAN', enforcement=enforcement)
        record['state'] = 'CANCELED_PENDING'
        record['outcome'] = 'CANCELED'
        record['outcome_code'] = 'CANCELED'
        return self._result(
            'CLEANUP_PENDING', code=record.get('cleanup_code') or 'CLEANUP_FAILED',
            ok=False, outcome='CANCELED', outcome_code='CANCELED',
            started=bool(record['started']), job_id=record['job_id'],
            resource_ids=list(record['owned_ids']),
            remaining=list(record['remaining']), cleanup='CLEANUP_PENDING',
            enforcement=enforcement)

    # ------------------------------------------------------------------
    # run
    # ------------------------------------------------------------------
    def run(self, prepared, *, timeout_seconds=None, clock_deadline=None,
            clock_highwater=None):
        job = self.require_prepared(prepared)
        if timeout_seconds is None:
            timeout_seconds = min(job.limits.step_timeout_seconds,
                                  job.limits.max_duration_seconds)
        timeout = self.require_timeout(timeout_seconds)
        with self._lock:
            record = self._jobs.get(job.job_id)
        if record is None:
            raise ExecutorError('INVALID_PREPARED_JOB', 'prepared job is not registered')
        # Bind execution to the exact immutable object returned by this
        # executor's own prepare/prepare_recipe.  A caller-forged PreparedJob
        # reusing a registered job id (for example with attacker-chosen step
        # argv) must never reach the runner.
        if record.get('prepared') is not job:
            raise ExecutorError('INVALID_PREPARED_JOB',
                                'prepared job is not registered')
        clock_state = self._new_clock_state(
            timeout, deadline=clock_deadline, highwater=clock_highwater)
        if record.get('recipe'):
            return self._run_recipe(job, timeout, record, clock_state)
        return self._run_single(job, timeout, record, clock_state)

    def _run_single(self, job, timeout, record, clock_state=None):
        """Single-container lifecycle used by Task 5 jobs and recipe steps."""
        lock = record['lock']
        with lock:
            if record['state'] != 'PREPARED':
                if (record.get('recipe')
                        and record.get('recipe_state') == 'RUNNING'
                        and record['state'] == 'CANCELED'
                        and record['cancel_requested']
                        and record.get('cleanup') in ('CLEAN', 'NOT_APPLICABLE')
                        and not record.get('remaining')):
                    # Cancellation arrived between recipe steps after the
                    # handoff was prepared.  Nothing was created for this
                    # step; let _run_recipe summarize it as NOT_RUN.
                    return self._result(
                        'CANCELED', code='CANCELED', ok=True,
                        outcome='CANCELED', outcome_code='CANCELED',
                        exit_code=None, started=False,
                        job_id=record['job_id'], resource_ids=[],
                        remaining=[], cleanup='CLEAN',
                        enforcement=NOT_VERIFIED_ENFORCEMENT,
                        step_skipped=True)
                raise ExecutorError('INVALID_PREPARED_JOB', 'prepared job was already run')
            if (record.get('recipe')
                    and record.get('recipe_state') == 'RUNNING'
                    and record['cancel_requested']):
                # Between-steps cancellation observed before creating any
                # container for this step.  Stop cleanly without side effects.
                record['state'] = 'CANCELED'
                record['outcome'] = 'CANCELED'
                record['outcome_code'] = 'CANCELED'
                record['exit_code'] = None
                record['cleanup'] = 'CLEAN'
                record['cleanup_code'] = None
                record['remaining'] = []
                return self._result(
                    'CANCELED', code='CANCELED', ok=True, outcome='CANCELED',
                    outcome_code='CANCELED', exit_code=None, started=False,
                    job_id=record['job_id'], resource_ids=[], remaining=[],
                    cleanup='CLEAN', enforcement=NOT_VERIFIED_ENFORCEMENT,
                    step_skipped=True)
            record['state'] = 'CREATING'
            self._record_attempt_identity(record)
            try:
                self._revalidate_workspace_capacity(record)
            except ExecutorError as exc:
                return self._capacity_no_container_locked(record, exc.code)
            boundary, _clock_remaining = self._clock_boundary(clock_state)
            if boundary in ('EXPIRED', 'UNAVAILABLE'):
                return self._clock_no_container_locked(record, boundary)

        # docker create -------------------------------------------------
        kind, result = self._invoke(job.create_argv, self._control_timeout)
        ambiguous = kind != 'ok'
        resource_id = None
        if kind == 'ok' and result.returncode == 0:
            output = self._stdout(result)
            candidate = output.strip() if isinstance(output, str) else ''
            if _HEX64_RE.fullmatch(candidate):
                resource_id = candidate
            else:
                ambiguous = True
        adopted = False
        if resource_id is None and ambiguous:
            adopted_id = self._adopt_created_by_name(record)
            if adopted_id is not None:
                resource_id = adopted_id
                adopted = True
        with lock:
            if resource_id is None:
                if not ambiguous:
                    # Docker refused create: no container was created.
                    if record['cancel_requested']:
                        record['state'] = 'CANCELED'
                        record['outcome'] = 'CANCELED'
                        record['outcome_code'] = 'CANCELED'
                        record['cleanup'] = 'CLEAN'
                        record['cleanup_code'] = None
                        record['remaining'] = []
                        self._record_attempt_identity(record)
                        return self._result(
                            'CANCELED', code='CANCELED', ok=True,
                            outcome='CANCELED', outcome_code='CANCELED',
                            started=False, job_id=record['job_id'],
                            resource_ids=[], remaining=[], cleanup='CLEAN')
                    record['state'] = 'CREATE_FAILED'
                    record['outcome'] = 'CREATE_FAILED'
                    record['outcome_code'] = 'CREATE_FAILED'
                    record['cleanup'] = 'NOT_APPLICABLE'
                    self._record_attempt_identity(record)
                    return self._result(
                        'CREATE_FAILED', code='CREATE_FAILED', ok=False,
                        outcome='CREATE_FAILED', outcome_code='CREATE_FAILED',
                        started=False, job_id=record['job_id'], cleanup='NOT_APPLICABLE')
                # Timeout/runner error/invalid create output: the container
                # may exist.  Missing inspect is not proof of absence.
                record['pending_name'] = record['name']
                record['resource_id'] = None
                record['owned_ids'] = []
                record['remaining'] = [record['name']]
                record['verified'] = False
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_UNVERIFIED'
                if record['cancel_requested']:
                    record['state'] = 'CANCELED_PENDING'
                    record['outcome'] = 'CANCELED'
                    record['outcome_code'] = 'CANCELED'
                else:
                    record['state'] = 'CLEANUP_PENDING'
                    record['outcome'] = 'CREATE_FAILED'
                    record['outcome_code'] = 'OWNERSHIP_UNVERIFIED'
                self._record_attempt_identity(record)
                return self._result(
                    'CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED', ok=False,
                    outcome=record['outcome'], outcome_code=record['outcome_code'],
                    started=False, job_id=record['job_id'], resource_ids=[],
                    remaining=[record['name']], cleanup='CLEANUP_PENDING')
            record['resource_id'] = resource_id
            record['owned_ids'] = [resource_id]
            record['remaining'] = [resource_id]
            record['state'] = 'CREATED'
            self._record_attempt_identity(record)
            if adopted:
                record['verified'] = True
            if record['cancel_requested']:
                # cancel() during in-flight CREATING could not clean up; the
                # container is now verifiable/owned, so remove it before any
                # start can occur.
                return self._finish_with_cleanup(
                    record, outcome='CANCELED', outcome_code='CANCELED',
                    exit_code=None, started=False, kill=False)
            boundary, _clock_remaining = self._clock_boundary(clock_state)
            if boundary in ('EXPIRED', 'UNAVAILABLE'):
                status = 'TIMEOUT' if boundary == 'EXPIRED' else 'BLOCKED'
                code = 'TIMEOUT' if boundary == 'EXPIRED' else 'CLOCK_UNAVAILABLE'
                return self._finish_with_cleanup(
                    record, outcome=status, outcome_code=code,
                    exit_code=None, started=False, kill=False)

        # Verify ownership and effective isolation before start ---------
        kind, document = self._inspect_container(resource_id)
        owned = (kind == 'ok' and _ownership_matches(
            document, resource_id=resource_id,
            owner_token=self.owner_token, job_id=record['job_id'],
            plan_id=record['plan'].plan_id, container_name=record['name']))
        with lock:
            if record['cancel_requested']:
                return self._cancellation_result_locked(record)
            if not owned:
                record['verified'] = False
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'OWNERSHIP_UNVERIFIED'
                record['outcome'] = 'CREATE_FAILED'
                record['outcome_code'] = 'OWNERSHIP_UNVERIFIED'
                record['state'] = 'CLEANUP_PENDING'
                return self._result(
                    'CREATE_FAILED', code='OWNERSHIP_UNVERIFIED', ok=False,
                    outcome='CREATE_FAILED', outcome_code='OWNERSHIP_UNVERIFIED',
                    started=False, job_id=record['job_id'],
                    resource_ids=[], remaining=[resource_id],
                    cleanup='CLEANUP_PENDING')
        missing = verify_container_isolation(
            document, plan=record['plan'], limits=record['limits'],
            snapshot_dir=record['prepared'].snapshot_dir,
            uid=self._uid, gid=self._gid,
            workspace_dir=record.get('workspace_dir'),
            workspace_capacity=record.get('workspace_capacity'))
        with lock:
            if record['cancel_requested']:
                return self._cancellation_result_locked(record)
            record['verified'] = True
            if missing:
                record['outcome'] = 'BLOCKED'
                record['outcome_code'] = 'ISOLATION_UNVERIFIED'
                cleanup, cleanup_code = self._cleanup_record_locked(record, kill=False)
                if cleanup == 'CLEAN':
                    record['state'] = 'BLOCKED'
                else:
                    record['state'] = 'CLEANUP_PENDING'
                return self._result(
                    'BLOCKED', code='ISOLATION_UNVERIFIED', ok=False,
                    outcome='BLOCKED', outcome_code='ISOLATION_UNVERIFIED',
                    started=False, job_id=record['job_id'],
                    resource_ids=list(record['owned_ids']),
                    remaining=list(record['remaining']), cleanup=cleanup,
                    missing=list(missing))
            try:
                self._revalidate_workspace_capacity(record)
            except ExecutorError as exc:
                return self._finish_with_cleanup(
                    record, outcome='BLOCKED', outcome_code=exc.code,
                    exit_code=None, started=False, kill=False)
            boundary, _clock_remaining = self._clock_boundary(clock_state)
            if boundary in ('EXPIRED', 'UNAVAILABLE'):
                status = 'TIMEOUT' if boundary == 'EXPIRED' else 'BLOCKED'
                code = 'TIMEOUT' if boundary == 'EXPIRED' else 'CLOCK_UNAVAILABLE'
                return self._finish_with_cleanup(
                    record, outcome=status, outcome_code=code,
                    exit_code=None, started=False, kill=False)
            # Re-checked under the same lock that publishes STARTING: once
            # cancel() observes STARTING it defers cleanup until start returns.
            record['isolation_verified'] = True
            record['state'] = 'STARTING'

        # docker start --------------------------------------------------
        kind, result = self._invoke(
            (self._docker, 'start', resource_id), self._control_timeout)
        start_failed = kind != 'ok' or result.returncode != 0
        ambiguous_start = kind != 'ok'
        with lock:
            if record['cancel_requested']:
                record['started'] = not start_failed
                return self._finish_with_cleanup(
                    record, outcome='CANCELED', outcome_code='CANCELED',
                    exit_code=None, started=not start_failed, kill=True)
            if start_failed:
                record['started'] = False
                if ambiguous_start:
                    # The daemon may have started the container even though
                    # the CLI failed or timed out.  Clean it up, but never let
                    # the service retry or keep the lease active.
                    return self._finish_with_cleanup(
                        record, outcome='START_FAILED',
                        outcome_code='START_UNVERIFIED', exit_code=None,
                        started=False, kill=True)
                return self._finish_with_cleanup(
                    record, outcome='START_FAILED', outcome_code='START_FAILED',
                    exit_code=None, started=False, kill=False)
            record['started'] = True
            record['state'] = 'RUNNING'
            # Persist the successful start before blocking on wait: a
            # controller crash during a long-running test must leave signed
            # evidence that this owned container actually started.
            self._record_attempt_identity(record)
            boundary, _clock_remaining = self._clock_boundary(clock_state)
            if boundary in ('EXPIRED', 'UNAVAILABLE'):
                status = 'TIMEOUT' if boundary == 'EXPIRED' else 'BLOCKED'
                code = 'TIMEOUT' if boundary == 'EXPIRED' else 'CLOCK_UNAVAILABLE'
                return self._finish_with_cleanup(
                    record, outcome=status, outcome_code=code,
                    exit_code=None, started=True, kill=True)
            wait_timeout = timeout
            if boundary == 'OK' and _clock_remaining is not None:
                wait_timeout = min(wait_timeout, _clock_remaining)

        # docker wait ---------------------------------------------------
        kind, result = self._invoke(
            (self._docker, 'wait', resource_id), wait_timeout)
        with lock:
            if record['cancel_requested']:
                return self._cancellation_result_locked(record)
            boundary, _clock_remaining = self._clock_boundary(clock_state)
            if boundary in ('EXPIRED', 'UNAVAILABLE'):
                status = 'TIMEOUT' if boundary == 'EXPIRED' else 'BLOCKED'
                code = 'TIMEOUT' if boundary == 'EXPIRED' else 'CLOCK_UNAVAILABLE'
                return self._finish_with_cleanup(
                    record, outcome=status, outcome_code=code,
                    exit_code=None, started=True, kill=True)
            if kind == 'timeout':
                return self._finish_with_cleanup(
                    record, outcome='TIMEOUT', outcome_code='TIMEOUT',
                    exit_code=None, started=True, kill=True)
            exit_code = None
            if kind == 'ok' and result.returncode == 0:
                output = self._stdout(result)
                candidate = output.strip() if isinstance(output, str) else ''
                if re.fullmatch(r'[0-9]{1,9}', candidate):
                    exit_code = int(candidate)
            if exit_code is None:
                return self._finish_with_cleanup(
                    record, outcome='EXECUTION_FAILED', outcome_code='WAIT_FAILED',
                    exit_code=None, started=True, kill=True)
            if exit_code == 0:
                outcome, outcome_code = 'COMPLETED', None
            else:
                outcome, outcome_code = 'EXECUTION_FAILED', 'NONZERO_EXIT'
            return self._finish_with_cleanup(
                record, outcome=outcome, outcome_code=outcome_code,
                exit_code=exit_code, started=True, kill=False)

    # ------------------------------------------------------------------
    # cancel
    # ------------------------------------------------------------------
    def cancel(self, job_id):
        try:
            job_id = self.require_job_id(job_id)
        except ExecutorError as exc:
            return self._result('BLOCKED', code=exc.code, ok=False,
                                cleanup='NOT_APPLICABLE')
        with self._lock:
            record = self._jobs.get(job_id)
        if record is None:
            return self._result('NOT_FOUND', code='UNKNOWN_JOB', ok=False,
                                job_id=job_id, cleanup='NOT_APPLICABLE')
        lock = record['lock']
        with lock:
            enforcement = (DOCKER_ENFORCEMENT if record.get('isolation_verified')
                           else NOT_VERIFIED_ENFORCEMENT)
            if record.get('recipe'):
                # A recipe phase contains several sequential single-container
                # steps.  Always record cancellation intent first; between two
                # steps no container is active and the phase must stop cleanly
                # instead of being mistaken for an already-finished job.
                record['cancel_requested'] = True
                between_steps = (
                    record.get('recipe_state') == 'RUNNING'
                    and (
                        (record.get('state') in (
                            'COMPLETED', 'EXECUTION_FAILED', 'BLOCKED',
                            'CREATE_FAILED', 'START_FAILED', 'TIMEOUT')
                         and record.get('cleanup') in ('CLEAN', 'NOT_APPLICABLE')
                         and not record.get('remaining'))
                        # Handoff window: per-step fields were reset for the
                        # next step but no container has been created yet.
                        or (record.get('state') == 'PREPARED'
                            and record.get('cleanup') in ('CLEAN', 'NOT_APPLICABLE')
                            and not record.get('remaining'))
                    )
                )
                if between_steps:
                    recipe_enforcement = (
                        DOCKER_ENFORCEMENT
                        if (record.get('isolation_verified')
                            or record.get('recipe_enforcement_verified'))
                        else NOT_VERIFIED_ENFORCEMENT)
                    return self._result(
                        'CANCELED', code='CANCELED', ok=True,
                        outcome='CANCELED', outcome_code='CANCELED',
                        started=bool(record.get('recipe_started')
                                     or record['started']), job_id=job_id,
                        resource_ids=list(record['owned_ids']), remaining=[],
                        cleanup='CLEAN', enforcement=recipe_enforcement)
            if record['state'] == 'CANCELED' and record['cleanup'] == 'CLEAN':
                return self._result(
                    'CANCELED', code='ALREADY_CANCELED', ok=True,
                    outcome='CANCELED', outcome_code='CANCELED',
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']), remaining=[],
                    cleanup='CLEAN', duplicate=True, enforcement=enforcement)
            if record['cleanup'] in ('CLEAN', 'NOT_APPLICABLE') and record['remaining'] == [] and (
                    record['state'] in ('COMPLETED', 'EXECUTION_FAILED', 'BLOCKED',
                                        'CREATE_FAILED', 'START_FAILED', 'TIMEOUT')):
                return self._result(
                    record['state'], code='ALREADY_FINISHED', ok=False,
                    outcome=record['outcome'], outcome_code=record['outcome_code'],
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']), remaining=[],
                    cleanup=record['cleanup'], duplicate=True,
                    enforcement=enforcement)
            if record['state'] == 'PREPARED':
                record['cancel_requested'] = True
                record['state'] = 'CANCELED'
                record['outcome'] = 'CANCELED'
                record['outcome_code'] = 'CANCELED'
                record['cleanup'] = 'CLEAN'
                return self._result(
                    'CANCELED', code='CANCELED', ok=True, outcome='CANCELED',
                    outcome_code='CANCELED', started=False, job_id=job_id,
                    cleanup='CLEAN', enforcement=enforcement)
            was_requested = bool(record['cancel_requested'])
            record['cancel_requested'] = True
            if record['state'] in ('CREATING', 'STARTING'):
                # create/start is still in flight inside the runner.  We
                # cannot prove whether a resource exists/was started, so a
                # clean result here would be a lie.  The run path observes
                # cancel_requested and performs verified cleanup (or reports
                # CLEANUP_PENDING / OWNERSHIP_UNVERIFIED) when it returns.
                if record['state'] == 'STARTING':
                    record['kill_pending'] = True
                record['cleanup'] = 'CLEANUP_PENDING'
                record['cleanup_code'] = 'CANCEL_IN_PROGRESS'
                return self._result(
                    'CLEANUP_PENDING', code='CANCEL_IN_PROGRESS', ok=False,
                    outcome='CANCELED', outcome_code='CANCELED',
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']),
                    remaining=list(record['remaining']),
                    cleanup='CLEANUP_PENDING', duplicate=was_requested,
                    enforcement=enforcement)
            kill = bool(record['started'] or record['state'] in (
                'RUNNING', 'CANCELED_PENDING'))
            if kill:
                record['kill_pending'] = True
            cleanup, cleanup_code = self._cleanup_record_locked(record, kill=kill)
            if cleanup == 'CLEAN':
                record['state'] = 'CANCELED'
                record['outcome'] = 'CANCELED'
                record['outcome_code'] = 'CANCELED'
                return self._result(
                    'CANCELED', code='CANCELED',
                    ok=True, outcome='CANCELED', outcome_code='CANCELED',
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']), remaining=[],
                    cleanup='CLEAN', duplicate=was_requested,
                    enforcement=enforcement)
            record['state'] = 'CANCELED_PENDING'
            if record['outcome'] in (None, 'CREATE_FAILED', 'START_FAILED'):
                record['outcome'] = 'CANCELED'
                record['outcome_code'] = 'CANCELED'
            return self._result(
                'CLEANUP_PENDING', code=cleanup_code or 'CLEANUP_FAILED',
                ok=False, outcome='CANCELED', outcome_code='CANCELED',
                started=bool(record['started']), job_id=job_id,
                resource_ids=list(record['owned_ids']),
                remaining=list(record['remaining']),
                cleanup='CLEANUP_PENDING', duplicate=was_requested,
                enforcement=enforcement)

    # ------------------------------------------------------------------
    # reconcile
    # ------------------------------------------------------------------
    def reconcile(self, job_id):
        try:
            job_id = self.require_job_id(job_id)
        except ExecutorError as exc:
            return self._result('BLOCKED', code=exc.code, ok=False,
                                cleanup='NOT_APPLICABLE')
        with self._lock:
            record = self._jobs.get(job_id)
        if record is None:
            return self._result('NOT_FOUND', code='UNKNOWN_JOB', ok=False,
                                job_id=job_id, cleanup='NOT_APPLICABLE')
        lock = record['lock']
        with lock:
            enforcement = (DOCKER_ENFORCEMENT if record.get('isolation_verified')
                           else NOT_VERIFIED_ENFORCEMENT)
            if (record['state'] in ('RUNNING', 'STARTING', 'CREATING', 'CREATED')
                    or (record.get('recipe')
                        and record.get('recipe_state') == 'RUNNING')):
                return self._result(
                    'BLOCKED', code='JOB_STILL_ACTIVE', ok=False, job_id=job_id,
                    started=bool(record['started']),
                    resource_ids=list(record['owned_ids']),
                    remaining=list(record['remaining']),
                    cleanup=record['cleanup'], enforcement=enforcement)

            def recipe_fields(outcome):
                if not record.get('recipe'):
                    return {}, False
                commands = [dict(item) for item in record.get('recipe_commands', ())]
                for item in commands:
                    if item.get('cleanup') == 'CLEANUP_PENDING':
                        item['cleanup'] = 'CLEAN'
                        item['status'] = outcome
                        item['code'] = record.get('outcome_code')
                        item['exit_code'] = record.get('exit_code')
                        item['ok'] = outcome in ('COMPLETED', 'CANCELED')
                record['recipe_commands'] = commands
                record['recipe_state'] = 'DONE'
                extra = {'phase': record.get('recipe_phase'),
                         'commands': commands}
                return extra, True

            if record['cleanup'] == 'CLEAN' and not record['remaining']:
                outcome = record['outcome'] or record['state']
                extra, is_recipe = recipe_fields(outcome)
                ok = ((outcome == 'COMPLETED' and record['outcome_code'] is None)
                      or (is_recipe and outcome == 'CANCELED'))
                return self._result(
                    outcome, code=record['outcome_code'],
                    ok=ok,
                    outcome=outcome, outcome_code=record['outcome_code'],
                    exit_code=record['exit_code'],
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']), remaining=[],
                    cleanup='CLEAN', reconciled=True, enforcement=enforcement,
                    **extra)
            cleanup, cleanup_code = self._cleanup_record_locked(
                record, kill=bool(record.get('kill_pending')))
            if cleanup == 'CLEAN':
                outcome = record['outcome'] or 'CANCELED'
                if record.get('cancel_requested'):
                    outcome = record['outcome'] or 'CANCELED'
                record['state'] = outcome
                extra, is_recipe = recipe_fields(outcome)
                ok = ((outcome == 'COMPLETED' and record['outcome_code'] is None)
                      or (is_recipe and outcome == 'CANCELED'))
                return self._result(
                    outcome, code=record['outcome_code'],
                    ok=ok,
                    outcome=outcome, outcome_code=record['outcome_code'],
                    exit_code=record['exit_code'],
                    started=bool(record['started']), job_id=job_id,
                    resource_ids=list(record['owned_ids']), remaining=[],
                    cleanup='CLEAN', reconciled=True, enforcement=enforcement,
                    **extra)
            outcome = record['outcome'] or 'EXECUTION_FAILED'
            return self._result(
                'CLEANUP_PENDING', code=cleanup_code or 'CLEANUP_FAILED',
                ok=False, outcome=outcome, outcome_code=record['outcome_code'],
                exit_code=record['exit_code'], started=bool(record['started']),
                job_id=job_id, resource_ids=list(record['owned_ids']),
                remaining=list(record['remaining']), cleanup='CLEANUP_PENDING',
                reconciled=True, enforcement=enforcement)

    def _record_attempt_identity(self, record, *, phase=None):
        """Notify the trusted controller of the attempt and actual container."""
        callback = self._attempt_callback
        if not callable(callback):
            return
        callback(record=self._owned_attempt_record(record, phase=phase))

    @staticmethod
    def _owned_attempt_record(record, *, phase=None):
        return {
            'job_id': record['job_id'],
            'plan_id': record['plan'].plan_id,
            'phase': phase or record.get('recipe_phase'),
            'container_name': record['name'],
            'resource_id': record.get('resource_id'),
            'owned_ids': list(record.get('owned_ids', [])),
            'remaining': list(record.get('remaining', [])),
            'state': record.get('state'),
            'cleanup': record.get('cleanup'),
            'started': bool(record.get('started')),
        }

    def inspect_named_pending(self, *, job_id, plan, owner_token,
                              container_name, attempt_id):
        """Verify a pending name without deleting it or guessing from job_id.

        The name must belong to the persisted attempt id and every Docker
        ownership/plan label must match.  A missing name after a possibly
        in-flight create is *unverified*, never proof of absence; the returned
        container id must be persisted by the controller before removal.
        """
        expected = ('rtc-' + attempt_id[4:]
                    if isinstance(attempt_id, str) and _JOB_ID_RE.fullmatch(attempt_id)
                    else None)
        if container_name != expected or not isinstance(job_id, str):
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED',
                                ok=False, job_id=job_id, cleanup='CLEANUP_PENDING')
        kind, document = self._inspect_container(container_name)
        if kind == 'missing':
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED',
                                ok=False, job_id=job_id, cleanup='CLEANUP_PENDING')
        if kind != 'ok':
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED',
                                ok=False, job_id=job_id, cleanup='CLEANUP_PENDING')
        candidate = document.get('Id')
        if (not isinstance(candidate, str) or not _HEX64_RE.fullmatch(candidate)
                or not _ownership_matches(
                    document, resource_id=candidate, owner_token=owner_token,
                    job_id=attempt_id, plan_id=plan.plan_id,
                    container_name=container_name)):
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_MISMATCH',
                                ok=False, job_id=job_id, cleanup='CLEANUP_PENDING')
        return self._result('VERIFIED', code=None, ok=True, job_id=job_id,
                            cleanup='NOT_APPLICABLE', resource_ids=[candidate],
                            remaining_resource_ids=[])

    def reconcile_recorded_container(self, *, job_id, plan, owner_token,
                                      resource_id, container_name, attempt_id):
        """Reconcile one persisted Docker container identity after restart.

        Unlike the legacy name-based helper, this requires the actual container
        id recorded by the trusted controller.  It checks the id, name, owner
        token, job id and plan id before acting.  A missing container is clean;
        an unverifiable one remains pending and is never removed by name.
        """
        expected_name = 'rtc-' + str(attempt_id)[4:] if isinstance(attempt_id, str) else None
        if (not isinstance(resource_id, str) or _HEX64_RE.fullmatch(resource_id) is None
                or container_name != expected_name
                or not isinstance(attempt_id, str)
                or _JOB_ID_RE.fullmatch(attempt_id) is None):
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED',
                                ok=False, job_id=job_id,
                                cleanup='CLEANUP_PENDING', reconciled=False,
                                remaining_resource_ids=[])
        kind, document = self._inspect_container(resource_id)
        if kind == 'missing':
            return self._result('CANCELED', code='CANCELED', ok=True,
                                outcome='CANCELED', outcome_code='CANCELED',
                                job_id=job_id, cleanup='CLEAN', reconciled=True,
                                resource_ids=[resource_id], remaining_resource_ids=[])
        if kind != 'ok' or not _ownership_matches(
                document, resource_id=resource_id, owner_token=owner_token,
                job_id=attempt_id, plan_id=plan.plan_id,
                container_name=container_name):
            return self._result('CLEANUP_PENDING', code='OWNERSHIP_UNVERIFIED',
                                ok=False, job_id=job_id,
                                cleanup='CLEANUP_PENDING', reconciled=False,
                                resource_ids=[resource_id],
                                remaining_resource_ids=[resource_id])
        state = document.get('State')
        if isinstance(state, Mapping) and state.get('Running') is True:
            killed = self._invoke((self._docker, 'kill', '--signal=KILL', resource_id),
                                  self._control_timeout)
            if killed[0] != 'ok' or killed[1].returncode != 0:
                return self._result('CLEANUP_PENDING', code='CLEANUP_FAILED',
                                    ok=False, cleanup='CLEANUP_PENDING',
                                    job_id=job_id, resource_ids=[resource_id],
                                    remaining_resource_ids=[resource_id])
        removed = self._invoke((self._docker, 'rm', '--force', '--volumes', resource_id),
                               self._control_timeout)
        if removed[0] != 'ok' or removed[1].returncode != 0:
            return self._result('CLEANUP_PENDING', code='CLEANUP_FAILED', ok=False,
                                cleanup='CLEANUP_PENDING', job_id=job_id,
                                resource_ids=[resource_id],
                                remaining_resource_ids=[resource_id])
        return self._result('CANCELED', code='CANCELED', ok=True,
                            outcome='CANCELED', outcome_code='CANCELED',
                            job_id=job_id, cleanup='CLEAN', reconciled=True,
                            resource_ids=[resource_id], remaining_resource_ids=[])


# Convenient explicit alias used by controller composition code.
DockerBackend = DockerExecutor

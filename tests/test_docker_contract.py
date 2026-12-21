"""Fail-closed executor, Docker adapter and controller-service contract tests.

Everything in this module is offline.  Docker commands are only *represented*
through an injected in-process fake runner; no Docker binary, daemon, socket,
network, subprocess or real HOME is used.  SyntheticExecutor is explicitly a
simulation and is never evidence of real enforcement.  Real Docker is NOT_RUN.
"""

import copy
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError, is_dataclass
from pathlib import Path
from unittest import mock
import contextlib
import io
import socket
import threading

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import controller_client as cc
import execution_budget as eb
import execution_plan as ep
import policy
import source_snapshot as ss
from tools.controller import docker_backend as db
from tools.controller import executor as ex
from tools.controller import service as svcmod
from tools.controller.approval import ApprovalAuthority, InMemoryApprovalBackend
from tools.controller.service import ControllerError, ControllerService


NOW = 1_700_000_000
ISSUED = NOW - 300
EXPIRES = NOW + 600
PRINCIPAL = 'alice'
GIB = 1024 ** 3
MIB = 1024 ** 2
PROJECT_ID = 'a' * 64
RUN_ID = '20261219-121212'
SOURCE_SHA256 = 'sha256:' + '1' * 64
IMAGE_DIGEST = 'sha256:' + '2' * 64
CONTAINER_ID = 'c' * 64
OWNER = 'owner-fixture-0001'


def force_rmtree(path):
    path = Path(path)
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    for directory, dirnames, filenames in os.walk(
            path, topdown=False, followlinks=False):
        for name in filenames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        for name in dirnames:
            candidate = Path(directory) / name
            if not candidate.is_symlink():
                try:
                    os.chmod(candidate, 0o700)
                except OSError:
                    pass
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def standard_limits():
    return {
        'cpu_count': 4,
        'memory_bytes': 8 * GIB,
        'max_duration_seconds': 3600,
        'build_retries': 2,
        'test_retries': 2,
    }


def admin_policy(**overrides):
    value = {
        'cpu_count': 16,
        'memory_bytes': 64 * GIB,
        'max_duration_seconds': 4 * 60 * 60,
        'build_retries': 5,
        'test_retries': 5,
        'max_processes': 256,
        'temp_disk_bytes': 20 * GIB,
        'log_bytes': 100 * MIB,
        'artifact_bytes': 500 * MIB,
        'step_timeout_seconds': 10 * 60,
    }
    value.update(overrides)
    return value


def host_capacity(**overrides):
    value = {
        'verified': True,
        'cpu_count': 8,
        'memory_bytes': 32 * GIB,
        'max_processes': 128,
        'temp_disk_bytes': 100 * GIB,
    }
    value.update(overrides)
    return value


def sample_plan_dict(**overrides):
    plan = {
        'schema_version': 1,
        'project_id': PROJECT_ID,
        'run_id': RUN_ID,
        'source_sha256': SOURCE_SHA256,
        'image_digest': IMAGE_DIGEST,
        'platform': {'os': 'linux', 'architecture': 'amd64'},
        'recipe_id': 'ctest-approved-v1',
        'test_ids': ['example-integration', 'example-unit'],
        'profiles': ['standard'],
        'limits': standard_limits(),
        'policy_version': ep.POLICY_VERSION,
    }
    plan.update(overrides)
    return ep.validate_plan(plan)


def frozen_plan(**overrides):
    return ex.ExecutionPlan.from_plan(sample_plan_dict(**overrides))


def effective_limits(**kwargs):
    return eb.effective_limits(
        'standard', admin_max=admin_policy(), host_capacity=host_capacity(),
        **kwargs)


def gate_request(mode='auto', **overrides):
    request = {
        'mode': 'AUTO' if str(mode).strip().lower() == 'auto' else 'INTERACTIVE',
        'environment': 'specified_isolated',
        'authorized': str(mode).strip().lower() == 'interactive',
        'isolation_verified': True,
        'test_available': True,
        'service_required': False,
        'service_available': None,
    }
    request.update(overrides)
    return request


def version_document(version='27.1.1'):
    major = version.split('.')[0]
    return {
        'Client': {'Version': version, 'ApiVersion': '1.46', 'Os': 'linux',
                   'Arch': 'amd64'},
        'Server': {'Version': version, 'ApiVersion': '1.46', 'Os': 'linux',
                   'Arch': 'amd64', 'Components': [{'Name': 'Engine'}]},
    }


def info_document(**overrides):
    value = {
        'ServerVersion': '27.1.1',
        'OSType': 'linux',
        'Architecture': 'x86_64',
        'CgroupVersion': '2',
        'CgroupDriver': 'systemd',
        'NCPU': 8,
        'MemTotal': 32 * GIB,
        'SecurityOptions': [
            'name=seccomp,profile=builtin',
            'name=rootless',
        ],
        'Runtimes': {'runc': {'path': 'runc'}},
    }
    value.update(overrides)
    return value


def image_document(**overrides):
    value = {
        'Id': IMAGE_DIGEST,
        'RepoTags': [],
        'RepoDigests': ['rtc-approved@' + IMAGE_DIGEST],
        'Os': 'linux',
        'Architecture': 'amd64',
    }
    value.update(overrides)
    return value


class RunnerUnavailable(Exception):
    pass


class ScriptedRunner:
    """In-process fake runner; records argv lists and never runs anything."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def run(self, argv, *, timeout):
        if not isinstance(argv, (list, tuple)) or isinstance(argv, str):
            raise AssertionError('runner must receive an argument list')
        for token in argv:
            if not isinstance(token, str) or '\x00' in token:
                raise AssertionError('runner arguments must be safe strings')
        recorded = tuple(argv)
        self.calls.append((recorded, timeout))
        return self.handler(recorded, timeout, self)

    def commands(self):
        return [argv for argv, _timeout in self.calls]

    def subcommands(self):
        result = []
        for argv in self.commands():
            self._reject_shell(argv)
            result.append(self._kind(argv))
        return result

    @staticmethod
    def _reject_shell(argv):
        if argv[0] != 'docker':
            raise AssertionError('only fixed docker executable is allowed')
        # Argument lists are passed without a shell.  No single token may be a
        # shell pipeline/chain representing multiple commands.
        for token in argv[1:]:
            for marker in (';', '&&', '||', '|', '$(', '`', '\n', '\r'):
                if marker in token and not token.startswith('rtc-'):
                    raise AssertionError('unexpected shell metacharacter')

    @staticmethod
    def _kind(argv):
        if len(argv) >= 2 and argv[1] == 'image':
            return 'image ' + argv[2]
        return argv[1] if len(argv) > 1 else ''


def ok(stdout=''):
    return db.CommandResult(returncode=0, stdout=stdout, stderr='')


def failed(stderr='SECRET_RAW_DIAGNOSTIC /etc/shadow', returncode=1):
    return db.CommandResult(returncode=returncode, stdout='', stderr=stderr)


class DockerSimulator:
    """Model Docker CLI responses from the argv the executor actually builds."""

    def __init__(self, *, version=None, info=None, image=None,
                 mutate_inspect=None, mutate_after_start=None,
                 fail_create=False, fail_start=False, fail_rm=0,
                 fail_kill=False, wait_mode='exit', exit_code=0,
                 on_wait=None, secret='SECRET_RAW_DIAGNOSTIC'):
        self.version = version_document() if version is None else version
        self.info = info_document() if info is None else info
        self.image = image_document() if image is None else image
        self.mutate_inspect = mutate_inspect
        self.mutate_after_start = mutate_after_start
        self.fail_create = fail_create
        self.fail_start = fail_start
        self.fail_rm = fail_rm
        self.fail_kill = fail_kill
        self.wait_mode = wait_mode
        self.exit_code = exit_code
        self.on_wait = on_wait
        self.secret = secret
        self.containers = {}
        self.by_name = {}
        self.running = set()
        self.wait_timeout = None
        self.kill_signal = None
        self.rm_targets = []

    def runner(self):
        return ScriptedRunner(self.handle)

    def handle(self, argv, timeout, runner):
        if argv == ('docker', 'version', '--format', '{{json .}}'):
            if isinstance(self.version, Exception):
                raise self.version
            if isinstance(self.version, db.CommandResult):
                return self.version
            return ok(json.dumps(self.version))
        if argv == ('docker', 'info', '--format', '{{json .}}'):
            if isinstance(self.info, Exception):
                raise self.info
            if isinstance(self.info, db.CommandResult):
                return self.info
            return ok(json.dumps(self.info))
        if (len(argv) == 6 and argv[:3] == ('docker', 'image', 'inspect')
                and argv[3] == '--format' and argv[4] == '{{json .}}'):
            if isinstance(self.image, Exception):
                raise self.image
            if isinstance(self.image, db.CommandResult):
                return self.image
            return ok(json.dumps(self.image))
        if argv[:2] == ('docker', 'create'):
            if self.fail_create:
                return failed('create ' + self.secret)
            doc = self._doc_from_create(argv)
            self.containers[doc['Id']] = doc
            self.by_name[doc['Name']] = doc['Id']
            return ok(doc['Id'] + '\n')
        if (len(argv) == 7 and argv[:3] == ('docker', 'inspect', '--type')
                and argv[3] == 'container' and argv[4] == '--format'
                and argv[5] == '{{json .}}'):
            target = argv[6]
            container_id = target if target in self.containers else self.by_name.get('/' + target)
            if container_id is None or container_id not in self.containers:
                return failed('No such container: ' + target)
            return ok(json.dumps(self.containers[container_id]))
        if len(argv) == 3 and argv[:2] == ('docker', 'start'):
            container_id = argv[2]
            if container_id not in self.containers:
                return failed('start missing ' + self.secret)
            if self.fail_start:
                return failed('start ' + self.secret)
            self.running.add(container_id)
            if self.mutate_after_start is not None:
                self.mutate_after_start(self.containers[container_id])
            return ok(container_id + '\n')
        if len(argv) == 3 and argv[:2] == ('docker', 'wait'):
            self.wait_timeout = timeout
            if self.on_wait is not None:
                outcome = self.on_wait(argv[2], self, timeout)
                if isinstance(outcome, db.CommandResult):
                    return outcome
                if isinstance(outcome, Exception):
                    raise outcome
            if self.wait_mode == 'timeout':
                raise db.RunnerTimeout('wait deadline')
            if self.wait_mode == 'fail':
                return failed('wait ' + self.secret)
            if isinstance(self.wait_mode, db.CommandResult):
                return self.wait_mode
            return ok(str(self.exit_code) + '\n')
        if len(argv) == 4 and argv[:2] == ('docker', 'kill'):
            if self.fail_kill:
                return failed('kill ' + self.secret)
            self.kill_signal = argv[2]
            self.running.discard(argv[3])
            if argv[3] not in self.containers:
                return failed('kill missing ' + self.secret)
            return ok(argv[3] + '\n')
        if argv[:3] == ('docker', 'rm', '--force'):
            container_id = argv[-1]
            self.rm_targets.append(container_id)
            if self.fail_rm:
                self.fail_rm -= 1
                return failed('rm ' + self.secret)
            if container_id not in self.containers:
                return failed('rm missing ' + self.secret)
            del self.containers[container_id]
            self.running.discard(container_id)
            return ok(container_id + '\n')
        raise AssertionError('unexpected docker command: ' + repr(argv))

    @staticmethod
    def _option(argv, name):
        for index, token in enumerate(argv):
            if token == name and index + 1 < len(argv):
                return argv[index + 1]
            if token.startswith(name + '='):
                return token[len(name) + 1:]
        return None

    def _doc_from_create(self, argv):
        create = argv[1:]
        name = self._option(create, '--name')
        labels = {}
        images_and_command = []
        skip_next = set()
        value_flags = {'--label'}
        for index, token in enumerate(create):
            if index in skip_next:
                continue
            if token in value_flags and index + 1 < len(create):
                value = create[index + 1]
                skip_next.add(index + 1)
                if token == '--label' and '=' in value:
                    key, val = value.split('=', 1)
                    labels[key] = val
            elif token.startswith('--label='):
                key, val = token[len('--label='):].split('=', 1)
                labels[key] = val
        # Everything after the image digest is the fixed controller command.
        image_index = next(i for i, token in enumerate(create)
                           if token.startswith('sha256:'))
        image_ref = create[image_index]
        tmpfs = {}
        tmp_indexes = [i for i, token in enumerate(create) if token == '--tmpfs']
        for i in tmp_indexes:
            spec = create[i + 1]
            destination, options = spec.split(':', 1)
            tmpfs[destination] = options
        mounts = []
        for mount in arg_values(create, '--mount'):
            fields = {}
            for part in mount.split(','):
                if '=' in part:
                    key, value = part.split('=', 1)
                    fields[key] = value
            mounts.append({
                'Type': fields.get('type', 'bind'),
                'Source': fields.get('source'),
                'Destination': fields.get('target'),
                'RW': not ('readonly' in mount.split(',') or 'ro' in fields),
                'Propagation': 'rprivate',
            })
        cpu_count = int((self._option(create, '--cpus') or '0'))
        memory = int((self._option(create, '--memory') or '0'))
        nano = cpu_count * 1_000_000_000
        doc = {
            'Id': CONTAINER_ID,
            'Name': '/' + (name or ''),
            'Config': {
                'User': self._option(create, '--user'),
                'Image': image_ref,
                'Labels': labels,
                'NetworkDisabled': '--network=none' in create,
                'OpenStdin': False,
                'Tty': False,
            },
            'HostConfig': {
                'ReadonlyRootfs': '--read-only' in create,
                'NetworkMode': (self._option(create, '--network') or ''),
                'CapDrop': [v.split('=', 1)[1] for v in create
                            if v.startswith('--cap-drop=')],
                'CapAdd': [v.split('=', 1)[1] for v in create
                           if v.startswith('--cap-add=')],
                'Privileged': '--privileged' in create,
                'SecurityOpt': [v.split('=', 1)[1] for v in create
                                if v.startswith('--security-opt=')],
                'PidMode': '',
                'IpcMode': (self._option(create, '--ipc') or ''),
                'UTSMode': (self._option(create, '--uts') or ''),
                'UsernsMode': (self._option(create, '--userns') or ''),
                'CgroupnsMode': (self._option(create, '--cgroupns') or ''),
                'Runtime': (self._option(create, '--runtime') or ''),
                'Devices': [],
                'DeviceRequests': None,
                'Binds': [],
                'Tmpfs': tmpfs,
                'PidsLimit': int((self._option(create, '--pids-limit') or '0')),
                'Memory': memory,
                'MemorySwap': int((self._option(create, '--memory-swap') or '0')),
                'NanoCpus': nano,
                'CpuQuota': 0,
                'CpuPeriod': 0,
                'Workdir': (self._option(create, '--workdir') or ''),
            },
            'Mounts': mounts,
        }
        if self.mutate_inspect is not None:
            self.mutate_inspect(doc)
        return doc


def workspace_capacity_provider(*, limit_bytes=None):
    """Offline stand-in for a trusted backend that attests /work capacity."""
    def provider(*, workspace, limits):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               limits.temp_disk_bytes // 4))
        value = (limits.temp_disk_bytes - tmp_bytes
                 if limit_bytes is None else limit_bytes)
        return {
            'verified': True, 'limit_bytes': value,
            'workspace': workspace['path'], 'dev': workspace['dev'],
            'ino': workspace['ino'], 'mount_type': 'bind',
        }
    return provider


DEFAULT_WORKSPACE_CAPACITY = workspace_capacity_provider()


def make_docker(runner=None, workspace_capacity=DEFAULT_WORKSPACE_CAPACITY,
                **kwargs):
    sim = DockerSimulator(**kwargs)
    fake = sim.runner() if runner is None else runner
    executor = db.DockerExecutor(
        runner=fake, command=('/bin/true',), owner_token=OWNER,
        workspace_capacity=workspace_capacity)
    return executor, fake, sim


class TempWorkspaceMixin:
    def make_temp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(force_rmtree, Path(temp.name))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.root = self.root if self.root.is_dir() else Path(temp.name)
        self.project = self.root / 'project'
        self.project.mkdir()
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.run_dir = self.workspace / 'runs' / RUN_ID
        self.run_dir.mkdir(parents=True)
        (self.project / 'tests' / 'approved').mkdir(parents=True)
        (self.project / 'tests' / 'approved' / 'test_unit.c').write_bytes(
            b'int main(void) { return 0; }\n')
        (self.project / 'tests' / 'approved' / 'test_integration.c').write_bytes(
            b'int main(void) { return 0; }\n')
        (self.project / 'README.md').write_bytes(b'# harmless fixture\n')
        self.snapshot_root = self.run_dir / 'execution' / 'snapshots'
        self.snapshot_dir = None

    def persist_snapshot(self, destination=None):
        snapshot = ss.create_snapshot(self.project, workspace_root=self.workspace)
        if destination is None:
            # Canonical run layout: execution/snapshots/<source-sha256-hex>.
            target = (self.snapshot_root
                      / snapshot['source_sha256'].split(':', 1)[1])
            self.snapshot_dir = target
        else:
            target = destination
        result = ss.persist_snapshot(
            self.project, snapshot, target, workspace_root=self.workspace)
        self.snapshot_manifest = result['snapshot']
        # Plans bind the real deterministic digest of this harmless fixture.
        global SOURCE_SHA256
        SOURCE_SHA256 = result['source_sha256']
        return result


class ExecutorInterfaceTests(unittest.TestCase):
    def test_executor_exposes_exact_lifecycle_interface(self):
        self.assertTrue(issubclass(db.DockerExecutor, ex.Executor))
        self.assertTrue(issubclass(ex.SyntheticExecutor, ex.Executor))
        self.assertEqual(ex.Executor.required_methods,
                         ('probe', 'prepare', 'run', 'cancel', 'reconcile'))
        for name in ex.Executor.required_methods:
            self.assertTrue(callable(getattr(ex.Executor, name)))
        with self.assertRaises(TypeError):
            ex.Executor()

    def test_execution_plan_is_immutable_and_accepts_only_validated_data(self):
        plan = frozen_plan()
        self.assertTrue(is_dataclass(plan))
        self.assertEqual(plan.plan_id, ep.plan_id(sample_plan_dict()))
        self.assertIsInstance(plan.test_ids, tuple)
        self.assertIsInstance(plan.profiles, tuple)
        with self.assertRaises(FrozenInstanceError):
            plan.image_digest = 'sha256:' + 'f' * 64
        with self.assertRaises(FrozenInstanceError):
            plan.test_ids = ('other',)
        with self.assertRaises(ex.ExecutorError) as caught:
            ex.ExecutionPlan.from_plan({'command': ['/bin/sh', '-c', 'id']})
        self.assertEqual(caught.exception.code, 'INVALID_PLAN')
        with self.assertRaises(ex.ExecutorError) as caught:
            ex.ExecutionPlan.from_plan('docker run --privileged')
        self.assertEqual(caught.exception.code, 'INVALID_PLAN')
        bad = sample_plan_dict()
        bad['command'] = 'echo pwned'
        with self.assertRaises(ex.ExecutorError) as caught:
            ex.ExecutionPlan.from_plan(bad)
        self.assertEqual(caught.exception.code, 'INVALID_PLAN')

    def test_executor_rejects_raw_plan_mappings_or_command_strings(self):
        executor, runner, _sim = make_docker()
        for raw in ({}, sample_plan_dict(), 'docker run --privileged', None):
            with self.subTest(raw_type=type(raw).__name__):
                with self.assertRaises(ex.ExecutorError) as caught:
                    executor.prepare(raw, snapshot_dir='/tmp/not-used',
                                     limits=effective_limits())
                self.assertEqual(caught.exception.code, 'INVALID_PLAN')
        self.assertEqual(runner.calls, [])

    def test_synthetic_backend_is_clearly_marked_and_never_claims_enforcement(self):
        synthetic = ex.SyntheticExecutor()
        self.assertEqual(synthetic.backend, 'synthetic')
        self.assertTrue(synthetic.synthetic)
        probe = synthetic.probe()
        self.assertTrue(probe['ok'])
        self.assertTrue(probe['synthetic'])
        self.assertEqual(probe['enforcement'], 'NONE_SYNTHETIC')
        plan = frozen_plan()
        prepared = synthetic.prepare(plan, snapshot_dir='/synthetic/not-used',
                                     limits=effective_limits())
        self.assertTrue(prepared.synthetic)
        self.assertEqual(prepared.plan_id, plan.plan_id)
        result = synthetic.run(prepared, timeout_seconds=10)
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertTrue(result['synthetic'])
        self.assertEqual(result['enforcement'], 'NONE_SYNTHETIC')
        self.assertFalse(result['started'])
        self.assertFalse(result['executed_real'])
        reconcile = synthetic.reconcile(prepared.job_id)
        self.assertEqual(reconcile['cleanup'], 'CLEAN')
        self.assertTrue(reconcile['synthetic'])
        second = synthetic.prepare(plan, snapshot_dir='/synthetic/not-used',
                                   limits=effective_limits())
        cancel = synthetic.cancel(second.job_id)
        self.assertEqual(cancel['status'], 'CANCELED')
        self.assertEqual(cancel['code'], 'CANCELED')
        replay = synthetic.cancel(second.job_id)
        self.assertEqual(replay['code'], 'ALREADY_CANCELED')
        self.assertTrue(replay['duplicate'])

    def test_synthetic_reconcile_does_not_claim_clean_with_remaining_resources(self):
        synthetic = ex.SyntheticExecutor(outcome='CLEANUP_PENDING')
        plan = frozen_plan()
        prepared = synthetic.prepare(plan, snapshot_dir='/synthetic/not-used',
                                     limits=effective_limits())
        result = synthetic.run(prepared, timeout_seconds=10)
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['remaining_resource_ids'],
                         ['synthetic-owned-' + prepared.job_id])
        reconciled = synthetic.reconcile(prepared.job_id)
        self.assertFalse(reconciled['ok'])
        self.assertEqual(reconciled['status'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['cleanup'], 'CLEANUP_PENDING')
        self.assertNotEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'],
                         ['synthetic-owned-' + prepared.job_id])
        self.assertTrue(reconciled['reconciled'])



def arg_value(argv, name):
    for index, token in enumerate(argv):
        if token == name and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith(name + '='):
            return token[len(name) + 1:]
    return None


def arg_values(argv, name):
    return [argv[i + 1] for i, token in enumerate(argv) if token == name]


class DockerProbeTests(unittest.TestCase):
    def probe(self, **kwargs):
        executor, runner, sim = make_docker(**kwargs)
        return executor.probe(), runner

    def test_probe_verifies_daemon_version_rootless_cgroup_runc_seccomp_and_capacity(self):
        result, runner = self.probe()
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'READY')
        self.assertIsNone(result['code'])
        self.assertEqual(result['backend'], 'docker')
        self.assertFalse(result['synthetic'])
        self.assertTrue(result['simulated'])
        self.assertFalse(result['executed_real'])
        self.assertTrue(result['capabilities']['verified'])
        self.assertTrue(result['capabilities']['daemon'])
        self.assertEqual(result['capabilities']['server_version'], '27.1.1')
        self.assertTrue(result['capabilities']['rootless'])
        self.assertEqual(result['capabilities']['cgroup_version'], '2')
        self.assertEqual(result['capabilities']['seccomp_profile'], 'builtin')
        self.assertEqual(result['capabilities']['runtime'], 'runc')
        self.assertEqual(result['capabilities']['architecture'], 'amd64')
        self.assertEqual(result['capabilities']['observed_capacity'],
                         {'cpu_count': 8, 'memory_bytes': 32 * GIB})
        self.assertEqual(runner.subcommands(), ['version', 'info'])
        self.assertNotIn('pull', runner.subcommands())

    def test_probe_accepts_effective_user_namespace_daemon_marker(self):
        info = info_document(SecurityOptions=['name=seccomp,profile=builtin',
                                              'name=userns'])
        result, _runner = self.probe(info=info)
        self.assertTrue(result['ok'])
        self.assertFalse(result['capabilities']['rootless'])
        self.assertTrue(result['capabilities']['user_namespace_isolation'])
        self.assertEqual(result['capabilities']['observed_capacity']['cpu_count'], 8)

    def test_probe_blocks_unverifiable_environment_fixed_codes_no_raw_echo(self):
        cases = [
            ('version_exception', dict(version=RunnerUnavailable('SECRET_RAW_DIAGNOSTIC /root')),
             'DOCKER_UNAVAILABLE'),
            ('version_nonzero', dict(version=failed()), 'DOCKER_UNAVAILABLE'),
            ('version_old', dict(version=version_document('23.0.9')),
             'DOCKER_VERSION_UNSUPPORTED'),
            ('version_invalid', dict(version=version_document('banana')),
             'DOCKER_VERSION_UNSUPPORTED'),
            ('windows_server', dict(version={'Client': {'Version': '27.1.1'},
                                               'Server': {'Version': '27.1.1', 'Os': 'windows',
                                                          'Arch': 'amd64'}}),
             'DOCKER_PLATFORM_UNSUPPORTED'),
            ('no_server', dict(version={'Client': {'Version': '27.1.1'}}),
             'DOCKER_UNAVAILABLE'),
            ('bad_json', dict(version=db.CommandResult(0, 'SECRET_RAW_DIAGNOSTIC {')),
             'DOCKER_PROTOCOL_ERROR'),
            ('info_exception', dict(info=RunnerUnavailable('SECRET_RAW_DIAGNOSTIC')),
             'DOCKER_UNAVAILABLE'),
            ('info_nonzero', dict(info=failed()), 'DOCKER_UNAVAILABLE'),
            ('info_windows', dict(info=info_document(OSType='windows')),
             'DOCKER_PLATFORM_UNSUPPORTED'),
            ('info_bad_json', dict(info=db.CommandResult(0, 'SECRET_RAW_DIAGNOSTIC not-json')),
             'DOCKER_PROTOCOL_ERROR'),
            ('rootful_no_userns', dict(info=info_document(
                SecurityOptions=['name=seccomp,profile=builtin'])),
             'DOCKER_ISOLATION_UNVERIFIED'),
            ('security_missing', dict(info=info_document(SecurityOptions=None)),
             'DOCKER_ISOLATION_UNVERIFIED'),
            ('cgroup_v1', dict(info=info_document(CgroupVersion='1')),
             'CGROUP_UNVERIFIED'),
            ('cgroup_missing', dict(info=info_document(CgroupVersion='')),
             'CGROUP_UNVERIFIED'),
            ('seccomp_unconfined', dict(info=info_document(
                SecurityOptions=['name=seccomp,profile=unconfined', 'name=rootless'])),
             'SECCOMP_UNVERIFIED'),
            ('seccomp_missing', dict(info=info_document(SecurityOptions=['name=rootless'])),
             'SECCOMP_UNVERIFIED'),
            ('runc_missing', dict(info=info_document(Runtimes={'kata': {'path': 'kata'}})),
             'DOCKER_RUNTIME_UNVERIFIED'),
            ('runtimes_missing', dict(info=info_document(Runtimes=None)),
             'DOCKER_RUNTIME_UNVERIFIED'),
            ('cpu_unknown', dict(info=info_document(NCPU=0)), 'HOST_CAPACITY_UNVERIFIED'),
            ('memory_bool', dict(info=info_document(MemTotal=True)), 'HOST_CAPACITY_UNVERIFIED'),
            ('memory_missing', dict(info=info_document(MemTotal=None)),
             'HOST_CAPACITY_UNVERIFIED'),
            ('arch_unknown', dict(info=info_document(Architecture='mips64')),
             'DOCKER_PLATFORM_UNSUPPORTED'),
        ]
        for name, kwargs, code in cases:
            with self.subTest(case=name):
                result, runner = self.probe(**kwargs)
                self.assertFalse(result['ok'])
                self.assertEqual(result['status'], 'BLOCKED')
                self.assertEqual(result['code'], code)
                self.assertFalse(result['executed_real'])
                self.assertFalse(result['started'])
                self.assertFalse(result['capabilities']['verified'])
                dumped = json.dumps(result)
                self.assertNotIn('SECRET_RAW_DIAGNOSTIC', dumped)
                self.assertNotIn('/etc/shadow', dumped)
                for kind in runner.subcommands():
                    self.assertIn(kind, ('version', 'info'))
                    self.assertNotIn('pull', runner.subcommands())
                    self.assertNotIn('run', runner.subcommands())

    def test_container_runtime_constructor_rejects_shell_style_command_and_host_binary(self):
        fake = ScriptedRunner(lambda argv, timeout, runner: failed())
        for kwargs in (
                dict(runner=fake, command='docker run --privileged'),
                dict(runner=fake, command=('/bin/sh -c id',)),
                dict(runner=fake, command=()),
                dict(runner=fake, executable='sh'),
                dict(runner=fake, executable='/tmp/project/evil-docker'),
                dict(runner=object()),
                dict(runner=fake, uid=0),
                dict(runner=fake, gid=0),
                dict(runner=fake, owner_token='bad token'),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ex.ExecutorError):
                    db.DockerExecutor(**kwargs)
        self.assertEqual(fake.calls, [])


class DockerPrepareTests(TempWorkspaceMixin, unittest.TestCase):
    def setUp(self):
        self.make_temp()
        self.persist_snapshot()

    def test_prepare_verifies_snapshot_and_exact_local_image_digest_without_pull(self):
        executor, runner, sim = make_docker()
        plan = frozen_plan()
        limits = effective_limits()
        prepared = executor.prepare(plan, snapshot_dir=str(self.snapshot_dir), limits=limits)
        self.assertIsInstance(prepared, ex.PreparedJob)
        self.assertEqual(prepared.backend, 'docker')
        self.assertFalse(prepared.synthetic)
        self.assertEqual(prepared.plan_id, plan.plan_id)
        self.assertEqual(prepared.image_digest, IMAGE_DIGEST)
        self.assertEqual(prepared.snapshot_dir, str(self.snapshot_dir.resolve()))
        self.assertEqual(prepared.owner_token, OWNER)
        self.assertEqual(runner.subcommands(), ['image inspect'])
        image_argv = runner.commands()[0]
        self.assertEqual(image_argv[-1], IMAGE_DIGEST)
        self.assertNotIn('pull', runner.subcommands())
        self.assertNotIn('build', runner.subcommands())
        self.assertNotIn('load', runner.subcommands())
        self.assertNotIn('create', runner.subcommands())

    def test_prepare_builds_argument_list_with_all_isolation_and_resource_limits(self):
        executor, runner, sim = make_docker()
        limits = effective_limits()
        prepared = executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                    limits=limits)
        argv = prepared.create_argv
        self.assertIsInstance(argv, tuple)
        self.assertTrue(all(isinstance(token, str) for token in argv))
        self.assertEqual(argv[:2], ('docker', 'create'))
        self.assertIn('--pull=never', argv)
        self.assertIn('--read-only', argv)
        self.assertIn('--cap-drop=ALL', argv)
        self.assertIn('--security-opt=no-new-privileges:true', argv)
        self.assertIn('--network=none', argv)
        self.assertIn('--ipc=none', argv)
        self.assertIn('--cgroupns=private', argv)
        self.assertIn('--runtime=runc', argv)
        self.assertIn('--log-driver=none', argv)
        self.assertEqual(arg_value(argv, '--user'), '65532:65532')
        self.assertEqual(arg_value(argv, '--workdir'), '/work')
        self.assertEqual(arg_value(argv, '--pids-limit'), str(limits.max_processes))
        self.assertEqual(arg_value(argv, '--memory'), str(limits.memory_bytes))
        self.assertEqual(arg_value(argv, '--memory-swap'), str(limits.memory_bytes))
        self.assertEqual(arg_value(argv, '--cpus'), str(limits.cpu_count))
        name = arg_value(argv, '--name')
        self.assertRegex(name, r'^rtc-[0-9a-f]{32}$')
        labels = dict(item.split('=', 1) for item in arg_values(argv, '--label'))
        self.assertEqual(labels[db.LABEL_MANAGED], 'true')
        self.assertEqual(labels[db.LABEL_OWNER], OWNER)
        self.assertEqual(labels[db.LABEL_JOB], prepared.job_id)
        self.assertEqual(labels[db.LABEL_PLAN], frozen_plan().plan_id)
        mount = arg_value(argv, '--mount')
        self.assertEqual(mount,
                         f'type=bind,source={self.snapshot_dir.resolve()},target=/src,readonly')
        tmpfs = dict(spec.split(':', 1) for spec in arg_values(argv, '--tmpfs'))
        self.assertEqual(set(tmpfs), {'/tmp', '/work'})
        tmp_options = dict(token.split('=', 1) if '=' in token else (token, True)
                           for token in tmpfs['/tmp'].split(','))
        work_options = dict(token.split('=', 1) if '=' in token else (token, True)
                            for token in tmpfs['/work'].split(','))
        self.assertEqual(int(tmp_options['size']) + int(work_options['size']),
                         limits.temp_disk_bytes)
        self.assertGreater(int(tmp_options['size']), 0)
        self.assertGreater(int(work_options['size']), 0)
        for flag in ('rw', 'nosuid', 'nodev', 'noexec'):
            self.assertIn(flag, tmp_options)
        for flag in ('rw', 'nosuid', 'nodev'):
            self.assertIn(flag, work_options)
        self.assertNotIn('noexec', work_options)
        self.assertEqual(work_options['uid'], '65532')
        self.assertEqual(work_options['gid'], '65532')
        self.assertEqual(work_options['mode'], '0700')
        digest_index = argv.index(IMAGE_DIGEST)
        self.assertEqual(argv[digest_index + 1:], ('/bin/true',))
        joined = '\0'.join(argv)
        for forbidden in ('--privileged', '--device', '--volume', '--network=host',
                          '--pid=host', '--ipc=host', '--uts=host', '--userns=host',
                          '--cap-add', 'docker.sock', '/var/run', '/home/', '--publish',
                          '--mount type=volume', '--security-opt=seccomp=unconfined'):
            self.assertNotIn(forbidden, argv)
        for token in argv:
            for marker in ('&&', '||', ';', '|', '$(', '`', '\n', '\r'):
                self.assertFalse(marker in token and not token.startswith(('rtc-', 'type=bind')),
                                 (marker, token))
        self.assertEqual(runner.subcommands(), ['image inspect'])

    def test_prepare_never_pulls_and_maps_image_problems_to_fixed_codes(self):
        cases = [
            ('missing', dict(image=failed('No such image SECRET_RAW_DIAGNOSTIC')),
             'IMAGE_NOT_AVAILABLE'),
            ('mismatch', dict(image=image_document(Id='sha256:' + 'f' * 64, RepoDigests=[])),
             'IMAGE_DIGEST_MISMATCH'),
            ('wrong_platform', dict(image=image_document(Architecture='arm64')),
             'IMAGE_PLATFORM_MISMATCH'),
            ('wrong_os', dict(image=image_document(Os='windows')),
             'IMAGE_PLATFORM_MISMATCH'),
            ('invalid_json', dict(image=db.CommandResult(0, 'SECRET_RAW_DIAGNOSTIC')),
             'IMAGE_INSPECT_FAILED'),
            ('runner_error', dict(image=RunnerUnavailable('SECRET_RAW_DIAGNOSTIC')),
             'IMAGE_NOT_AVAILABLE'),
        ]
        for name, kwargs, code in cases:
            with self.subTest(case=name):
                executor, runner, sim = make_docker(**kwargs)
                with self.assertRaises(ex.ExecutorError) as caught:
                    executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                     limits=effective_limits())
                self.assertEqual(caught.exception.code, code)
                dumped = repr(caught.exception) + caught.exception.message
                self.assertNotIn('SECRET_RAW_DIAGNOSTIC', dumped)
                self.assertEqual(runner.subcommands(), ['image inspect'])
                self.assertEqual(sim.containers, {})

    def test_prepare_accepts_repo_digest_reference_when_image_id_differs(self):
        image = image_document(Id='sha256:' + 'e' * 64,
                               RepoDigests=['rtc-approved@' + IMAGE_DIGEST])
        executor, runner, sim = make_docker(image=image)
        prepared = executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                    limits=effective_limits())
        self.assertEqual(prepared.image_digest, IMAGE_DIGEST)
        self.assertEqual(runner.subcommands(), ['image inspect'])

    def test_tampered_changed_or_missing_snapshot_blocks_before_any_runner_call(self):
        plan = frozen_plan()
        # Missing artifact directory.
        executor, runner, _sim = make_docker()
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(plan, snapshot_dir=str(self.root / 'absent'),
                             limits=effective_limits())
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        self.assertEqual(runner.calls, [])
        # Plan expects a different immutable source digest.
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(frozen_plan(source_sha256='sha256:' + '3' * 64),
                             snapshot_dir=str(self.snapshot_dir),
                             limits=effective_limits())
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        self.assertEqual(runner.calls, [])
        # Modify one artifact file but restore read-only modes: content tamper.
        artifact = self.snapshot_dir
        os.chmod(artifact / 'README.md', 0o644)
        (artifact / 'README.md').write_bytes(b'# malicious change\n')
        os.chmod(artifact / 'README.md', 0o444)
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(plan, snapshot_dir=str(artifact),
                             limits=effective_limits())
        self.assertEqual(caught.exception.code, 'SNAPSHOT_TAMPERED')
        self.assertEqual(runner.calls, [])

    def test_prepare_rejects_unrepresentable_snapshot_path_and_unapproved_limits(self):
        comma = self.root / 'artifact,with-comma'
        self.persist_snapshot(comma)
        executor, runner, _sim = make_docker()
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(frozen_plan(), snapshot_dir=str(comma),
                             limits=effective_limits())
        self.assertEqual(caught.exception.code, 'UNSAFE_SNAPSHOT_PATH')
        self.assertEqual(runner.calls, [])
        from dataclasses import replace
        widening = replace(effective_limits(), cpu_count=5)
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                             limits=widening)
        self.assertEqual(caught.exception.code, 'INVALID_LIMITS')
        self.assertEqual(runner.calls, [])
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                             limits={'cpu_count': 4})
        self.assertEqual(caught.exception.code, 'INVALID_LIMITS')
        self.assertEqual(runner.calls, [])

    def test_prepared_job_from_another_backend_is_rejected(self):
        first, runner1, _sim = make_docker()
        second, runner2, _sim2 = make_docker()
        prepared = first.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                 limits=effective_limits())
        with self.assertRaises(ex.ExecutorError) as caught:
            second.run(prepared, timeout_seconds=10)
        self.assertEqual(caught.exception.code, 'INVALID_PREPARED_JOB')
        self.assertEqual(runner2.calls, [])
        with self.assertRaises(ex.ExecutorError):
            first.run('docker run --privileged', timeout_seconds=10)
        self.assertEqual(runner1.subcommands(), ['image inspect'])


class DockerLifecycleTests(TempWorkspaceMixin, unittest.TestCase):
    def setUp(self):
        self.make_temp()
        self.persist_snapshot()

    def prepare(self, **kwargs):
        executor, runner, sim = make_docker(**kwargs)
        prepared = executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                    limits=effective_limits())
        return executor, runner, sim, prepared

    def assert_no_raw(self, result_or_exc):
        dumped = repr(result_or_exc)
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', dumped)
        self.assertNotIn('/etc/shadow', dumped)

    def assert_no_global_cleanup(self, runner):
        for argv in runner.commands():
            self.assertIsInstance(argv, tuple)
            self.assertEqual(argv[0], 'docker')
            for forbidden in ('prune', 'system', 'ps', 'volume', 'network', 'images',
                              'pull', 'run', 'build', 'load'):
                self.assertNotIn(forbidden, argv)
            for token in argv:
                self.assertNotIn('--all', token)
                self.assertNotIn('-aq', token)

    def test_successful_exit_cleans_only_owned_id_and_reports_completed(self):
        executor, runner, sim, prepared = self.prepare()
        result = executor.run(prepared, timeout_seconds=120)
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertIsNone(result['code'])
        self.assertEqual(result['outcome'], 'COMPLETED')
        self.assertEqual(result['exit_code'], 0)
        self.assertTrue(result['started'])
        self.assertFalse(result['synthetic'])
        self.assertTrue(result['simulated'])
        self.assertFalse(result['executed_real'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [])
        kinds = runner.subcommands()
        self.assertEqual(kinds, ['image inspect', 'create', 'inspect', 'start',
                                 'wait', 'inspect', 'rm'])
        self.assertEqual(runner.commands()[1], prepared.create_argv)
        self.assertEqual(sim.wait_timeout, 120)
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.kill_signal, None)
        self.assertEqual(sim.containers, {})
        rm_argv = runner.commands()[-1]
        self.assertEqual(rm_argv, ('docker', 'rm', '--force', '--volumes', CONTAINER_ID))
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)

    def test_nonzero_exit_is_execution_failed_not_success_and_is_cleaned(self):
        executor, runner, sim, prepared = self.prepare(exit_code=7)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'EXECUTION_FAILED')
        self.assertEqual(result['code'], 'NONZERO_EXIT')
        self.assertEqual(result['exit_code'], 7)
        self.assertTrue(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assert_no_global_cleanup(runner)

    def test_create_failure_returns_fixed_code_starts_nothing_and_cleans_nothing(self):
        executor, runner, sim, prepared = self.prepare(fail_create=True)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CREATE_FAILED')
        self.assertEqual(result['code'], 'CREATE_FAILED')
        self.assertEqual(result['outcome'], 'CREATE_FAILED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'NOT_APPLICABLE')
        self.assertEqual(result['resource_ids'], [])
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertEqual(runner.subcommands(), ['image inspect', 'create'])
        self.assertEqual(sim.rm_targets, [])
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)

    def test_start_failure_removes_only_the_owned_recorded_container(self):
        executor, runner, sim, prepared = self.prepare(fail_start=True)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'START_FAILED')
        self.assertEqual(result['code'], 'START_FAILED')
        self.assertEqual(result['outcome'], 'START_FAILED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [])
        kinds = runner.subcommands()
        self.assertIn('start', kinds)
        self.assertNotIn('wait', kinds)
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)

    def test_timeout_kills_owned_container_cleans_and_reports_timeout(self):
        executor, runner, sim, prepared = self.prepare(wait_mode='timeout')
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertEqual(result['outcome'], 'TIMEOUT')
        self.assertIsNone(result['exit_code'])
        self.assertTrue(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertEqual(sim.wait_timeout, 120)
        self.assertEqual(sim.kill_signal, '--signal=KILL')
        kill_argv = [argv for argv in runner.commands() if argv[1] == 'kill']
        self.assertEqual(kill_argv, [('docker', 'kill', '--signal=KILL', CONTAINER_ID)])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)

    def test_cleanup_failure_records_pending_and_reconcile_retries_only_owned_id(self):
        executor, runner, sim, prepared = self.prepare(fail_rm=1)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'CLEANUP_FAILED')
        self.assertEqual(result['outcome'], 'COMPLETED')
        self.assertEqual(result['exit_code'], 0)
        self.assertTrue(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertIn(CONTAINER_ID, sim.containers)
        self.assert_no_raw(result)

        before = len(runner.calls)
        reconciled = executor.reconcile(prepared.job_id)
        self.assertTrue(reconciled['ok'])
        self.assertEqual(reconciled['status'], 'COMPLETED')
        self.assertIsNone(reconciled['code'])
        self.assertEqual(reconciled['outcome'], 'COMPLETED')
        self.assertEqual(reconciled['exit_code'], 0)
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'], [])
        self.assertTrue(reconciled['reconciled'])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID, CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertNotIn('prune', [token for argv in runner.commands() for token in argv])
        # Idempotent reconcile after clean issues no further commands.
        count = len(runner.calls)
        again = executor.reconcile(prepared.job_id)
        self.assertTrue(again['ok'])
        self.assertEqual(again['cleanup'], 'CLEAN')
        self.assertEqual(len(runner.calls), count)
        self.assertGreaterEqual(count, before)
        self.assert_no_global_cleanup(runner)

    def test_cancel_running_job_terminates_owned_container_and_duplicate_is_idempotent(self):
        holder = {}

        def on_wait(container_id, sim, timeout):
            holder['cancel'] = holder['executor'].cancel(holder['job_id'])
            raise db.RunnerTimeout('wait interrupted after cancellation')

        executor, runner, sim, prepared = self.prepare(on_wait=on_wait)
        holder['executor'] = executor
        holder['job_id'] = prepared.job_id
        result = executor.run(prepared, timeout_seconds=120)
        cancel = holder['cancel']
        self.assertEqual(cancel['status'], 'CANCELED')
        self.assertEqual(cancel['code'], 'CANCELED')
        self.assertTrue(cancel['ok'])
        self.assertFalse(cancel['duplicate'])
        self.assertEqual(cancel['cleanup'], 'CLEAN')
        self.assertEqual(cancel['resource_ids'], [CONTAINER_ID])
        self.assertEqual(cancel['remaining_resource_ids'], [])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertTrue(result['ok'])
        self.assertTrue(result['started'])
        self.assertIsNone(result['exit_code'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(sim.kill_signal, '--signal=KILL')
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        count = len(runner.calls)
        replay = executor.cancel(prepared.job_id)
        self.assertEqual(replay['status'], 'CANCELED')
        self.assertEqual(replay['code'], 'ALREADY_CANCELED')
        self.assertTrue(replay['duplicate'])
        self.assertEqual(replay['cleanup'], 'CLEAN')
        self.assertEqual(replay['resource_ids'], [CONTAINER_ID])
        self.assertEqual(len(runner.calls), count)
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)
        self.assert_no_raw(cancel)

    def test_cancel_cleanup_failure_records_pending_and_reconcile_finishes_only_owned(self):
        holder = {}

        def on_wait(container_id, sim, timeout):
            holder['cancel'] = holder['executor'].cancel(holder['job_id'])
            raise db.RunnerTimeout('wait interrupted after cancellation')

        executor, runner, sim, prepared = self.prepare(fail_rm=1, on_wait=on_wait)
        holder['executor'] = executor
        holder['job_id'] = prepared.job_id
        result = executor.run(prepared, timeout_seconds=120)
        cancel = holder['cancel']
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['code'], 'CLEANUP_FAILED')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['outcome'], 'CANCELED')
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['remaining_resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'CLEANUP_FAILED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['ok'])
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertIn(CONTAINER_ID, sim.containers)

        reconciled = executor.reconcile(prepared.job_id)
        self.assertEqual(reconciled['status'], 'CANCELED')
        self.assertEqual(reconciled['code'], 'CANCELED')
        self.assertEqual(reconciled['outcome'], 'CANCELED')
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'], [])
        self.assertTrue(reconciled['reconciled'])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID, CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        count = len(runner.calls)
        replay = executor.cancel(prepared.job_id)
        self.assertEqual(replay['code'], 'ALREADY_CANCELED')
        self.assertEqual(len(runner.calls), count)
        self.assert_no_global_cleanup(runner)
        self.assert_no_raw(result)
        self.assert_no_raw(cancel)

    def test_cancel_unknown_or_invalid_job_ids_issue_no_docker_commands(self):
        executor, runner, sim, prepared = self.prepare()
        before = len(runner.calls)
        unknown = executor.cancel('job-' + '0' * 32)
        self.assertEqual(unknown['status'], 'NOT_FOUND')
        self.assertEqual(unknown['code'], 'UNKNOWN_JOB')
        invalid = executor.cancel('--all')
        self.assertEqual(invalid['status'], 'BLOCKED')
        self.assertEqual(invalid['code'], 'INVALID_JOB_ID')
        self.assertEqual(len(runner.calls), before)
        unknown_reconcile = executor.reconcile('job-' + '0' * 32)
        self.assertEqual(unknown_reconcile['code'], 'UNKNOWN_JOB')
        self.assertEqual(len(runner.calls), before)

    def test_ownership_mismatch_before_start_never_removes_or_starts_container(self):
        def foreign_labels(doc):
            doc['Config']['Labels'][db.LABEL_OWNER] = 'someone-else'
            doc['Config']['Labels'][db.LABEL_JOB] = 'job-' + '9' * 32

        executor, runner, sim, prepared = self.prepare(mutate_inspect=foreign_labels)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CREATE_FAILED')
        self.assertEqual(result['code'], 'OWNERSHIP_UNVERIFIED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['resource_ids'], [])
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        kinds = runner.subcommands()
        self.assertNotIn('start', kinds)
        self.assertNotIn('wait', kinds)
        self.assertNotIn('rm', kinds)
        self.assertEqual(sim.rm_targets, [])
        self.assertIn(CONTAINER_ID, sim.containers)
        reconciled = executor.reconcile(prepared.job_id)
        self.assertEqual(reconciled['status'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['code'], 'OWNERSHIP_MISMATCH')
        self.assertEqual(reconciled['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['remaining_resource_ids'], [CONTAINER_ID])
        self.assertEqual(sim.rm_targets, [])
        self.assertIn(CONTAINER_ID, sim.containers)
        self.assert_no_global_cleanup(runner)

    def test_ownership_change_after_start_blocks_cleanup_of_foreign_container(self):
        def replace_owner(doc):
            doc['Config']['Labels'][db.LABEL_OWNER] = 'other-controller'

        executor, runner, sim, prepared = self.prepare(mutate_after_start=replace_owner)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'OWNERSHIP_MISMATCH')
        self.assertEqual(result['outcome'], 'COMPLETED')
        self.assertEqual(result['exit_code'], 0)
        self.assertTrue(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertEqual(sim.rm_targets, [])
        self.assertIn(CONTAINER_ID, sim.containers)
        reconciled = executor.reconcile(prepared.job_id)
        self.assertEqual(reconciled['status'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['code'], 'OWNERSHIP_MISMATCH')
        self.assertEqual(sim.rm_targets, [])
        self.assertIn(CONTAINER_ID, sim.containers)
        self.assert_no_global_cleanup(runner)

    def test_wait_failure_kills_cleans_and_maps_to_fixed_code(self):
        executor, runner, sim, prepared = self.prepare(wait_mode='fail')
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'EXECUTION_FAILED')
        self.assertEqual(result['code'], 'WAIT_FAILED')
        self.assertIsNone(result['exit_code'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(sim.kill_signal, '--signal=KILL')
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assert_no_raw(result)

    def test_prepared_job_cannot_run_twice(self):
        executor, runner, sim, prepared = self.prepare()
        first = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(first['status'], 'COMPLETED')
        count = len(runner.calls)
        with self.assertRaises(ex.ExecutorError) as caught:
            executor.run(prepared, timeout_seconds=120)
        self.assertEqual(caught.exception.code, 'INVALID_PREPARED_JOB')
        self.assertEqual(len(runner.calls), count)


class DockerCancellationRaceTests(TempWorkspaceMixin, unittest.TestCase):
    """Deterministic blocking-runner races for create/start/cancel."""

    def setUp(self):
        self.make_temp()
        self.persist_snapshot()

    def prepare_with(self, sim, handler):
        runner = ScriptedRunner(handler)
        executor = db.DockerExecutor(
            runner=runner, command=('/bin/true',), owner_token=OWNER)
        prepared = executor.prepare(
            frozen_plan(), snapshot_dir=str(self.snapshot_dir),
            limits=effective_limits())
        return executor, runner, prepared

    @staticmethod
    def run_in_thread(executor, prepared, holder):
        def invoke():
            try:
                holder['run'] = executor.run(prepared, timeout_seconds=120)
            except BaseException as exc:  # surfaced by the test assertion
                holder['error'] = exc
        thread = threading.Thread(target=invoke)
        thread.start()
        return thread

    def test_cancel_during_blocked_create_is_pending_and_run_cleans_without_start(self):
        sim = DockerSimulator()
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                entered.set()
                if not release.wait(5):
                    raise AssertionError('create gate was not released')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        holder = {}
        thread = self.run_in_thread(executor, prepared, holder)
        try:
            self.assertTrue(entered.wait(5))
            cancel = executor.cancel(prepared.job_id)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['outcome'], 'CANCELED')
        result = holder['run']
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())

    def test_cancel_during_blocked_start_is_pending_then_run_kills_and_removes(self):
        sim = DockerSimulator()
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'start'):
                outcome = original(argv, timeout, runner)
                entered.set()
                if not release.wait(5):
                    raise AssertionError('start gate was not released')
                return outcome
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        holder = {}
        thread = self.run_in_thread(executor, prepared, holder)
        try:
            self.assertTrue(entered.wait(5))
            cancel = executor.cancel(prepared.job_id)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['outcome'], 'CANCELED')
        result = holder['run']
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertTrue(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.kill_signal, '--signal=KILL')
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())

    def test_cancel_during_blocked_start_then_start_failure_is_canceled_not_retryable(self):
        sim = DockerSimulator()
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'start'):
                entered.set()
                if not release.wait(5):
                    raise AssertionError('start gate was not released')
                return failed('start failed after cancellation')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        holder = {}
        thread = self.run_in_thread(executor, prepared, holder)
        try:
            self.assertTrue(entered.wait(5))
            cancel = executor.cancel(prepared.job_id)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        result = holder['run']
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())
        replay = executor.cancel(prepared.job_id)
        self.assertEqual(replay['code'], 'ALREADY_CANCELED')
        self.assertEqual(replay['cleanup'], 'CLEAN')

    def test_cancel_during_ownership_inspect_with_failed_rm_never_starts(self):
        sim = DockerSimulator(fail_rm=1)
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()
        blocked = [False]

        def handler(argv, timeout, runner):
            if (argv[:2] == ('docker', 'inspect') and argv[-1] == CONTAINER_ID
                    and not blocked[0]):
                blocked[0] = True
                entered.set()
                if not release.wait(5):
                    raise AssertionError('inspect gate was not released')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        holder = {}
        thread = self.run_in_thread(executor, prepared, holder)
        try:
            self.assertTrue(entered.wait(5))
            cancel = executor.cancel(prepared.job_id)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['code'], 'CLEANUP_FAILED')
        self.assertEqual(cancel['outcome'], 'CANCELED')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(cancel['remaining_resource_ids'], [CONTAINER_ID])
        result = holder['run']
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'CLEANUP_FAILED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.running, set())
        self.assertIn(CONTAINER_ID, sim.containers)
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        reconciled = executor.reconcile(prepared.job_id)
        self.assertEqual(reconciled['status'], 'CANCELED')
        self.assertEqual(reconciled['code'], 'CANCELED')
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'], [])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())

    def test_ambiguous_create_timeout_missing_inspect_is_ownership_unverified_pending(self):
        sim = DockerSimulator()
        original = sim.handle

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                raise db.RunnerTimeout('create deadline exceeded')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'OWNERSHIP_UNVERIFIED')
        self.assertEqual(result['outcome'], 'CREATE_FAILED')
        self.assertEqual(result['outcome_code'], 'OWNERSHIP_UNVERIFIED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['resource_ids'], [])
        self.assertEqual(result['remaining_resource_ids'], [prepared.container_name])
        self.assertEqual(sim.rm_targets, [])
        self.assertEqual(sim.containers, {})
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        reconciled = executor.reconcile(prepared.job_id)
        self.assertFalse(reconciled['ok'])
        self.assertEqual(reconciled['status'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['code'], 'OWNERSHIP_UNVERIFIED')
        self.assertEqual(reconciled['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(reconciled['remaining_resource_ids'], [prepared.container_name])
        self.assertEqual(sim.rm_targets, [])
        self.assertTrue(reconciled['reconciled'])

    def test_ambiguous_create_timeout_inspect_error_is_also_pending(self):
        sim = DockerSimulator()
        original = sim.handle

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                raise db.RunnerTimeout('create deadline exceeded')
            if argv[:2] == ('docker', 'inspect') and argv[-1].startswith('rtc-'):
                raise RuntimeError('daemon inspect exploded')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'OWNERSHIP_UNVERIFIED')
        self.assertEqual(result['outcome'], 'CREATE_FAILED')
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['remaining_resource_ids'], [prepared.container_name])
        self.assertEqual(sim.rm_targets, [])

    def test_cancel_during_ambiguous_create_adopts_and_cleans_owned_container(self):
        sim = DockerSimulator()
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                entered.set()
                if not release.wait(5):
                    raise AssertionError('create gate was not released')
                original(argv, timeout, runner)
                raise db.RunnerTimeout('create result was lost')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        holder = {}
        thread = self.run_in_thread(executor, prepared, holder)
        try:
            self.assertTrue(entered.wait(5))
            cancel = executor.cancel(prepared.job_id)
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        result = holder['run']
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())

    def test_start_timeout_is_cleaned_but_marked_start_unverified(self):
        sim = DockerSimulator()
        original = sim.handle

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'start'):
                original(argv, timeout, runner)
                raise db.RunnerTimeout('start deadline exceeded')
            return original(argv, timeout, runner)

        executor, runner, prepared = self.prepare_with(sim, handler)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'START_FAILED')
        self.assertEqual(result['code'], 'START_UNVERIFIED')
        self.assertEqual(result['outcome'], 'START_FAILED')
        self.assertEqual(result['outcome_code'], 'START_UNVERIFIED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.kill_signal, '--signal=KILL')
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())


def _mutate(host=None, config=None, mounts=None, tmpfs=None, top=None):
    def apply(doc):
        if top is not None:
            top(doc)
        for key, value in (host or {}).items():
            if value is _DELETE:
                doc['HostConfig'].pop(key, None)
            else:
                doc['HostConfig'][key] = value
        for key, value in (config or {}).items():
            if value is _DELETE:
                doc['Config'].pop(key, None)
            else:
                doc['Config'][key] = value
        if mounts is not None:
            doc['Mounts'] = mounts(doc['Mounts']) if callable(mounts) else mounts
        for key, value in (tmpfs or {}).items():
            if value is _DELETE:
                doc['HostConfig']['Tmpfs'].pop(key, None)
            else:
                doc['HostConfig']['Tmpfs'][key] = value
    return apply


_DELETE = object()


def _without_tmp_option(destination, option):
    def apply(doc):
        spec = doc['HostConfig']['Tmpfs'][destination]
        options = [item for item in spec.split(',') if item != option]
        doc['HostConfig']['Tmpfs'][destination] = ','.join(options)
    return apply


def _with_tmp_size(destination, size):
    def apply(doc):
        spec = doc['HostConfig']['Tmpfs'][destination]
        options = [item for item in spec.split(',') if not item.startswith('size=')]
        options.append(f'size={size}')
        doc['HostConfig']['Tmpfs'][destination] = ','.join(options)
    return apply


class DockerEffectiveIsolationTests(TempWorkspaceMixin, unittest.TestCase):
    def setUp(self):
        self.make_temp()
        self.persist_snapshot()
        self.limits = effective_limits()
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES, self.limits.temp_disk_bytes // 4))
        self.tmp_bytes = tmp_bytes
        self.work_bytes = self.limits.temp_disk_bytes - tmp_bytes

    def run_case(self, mutate, **kwargs):
        executor, runner, sim = make_docker(mutate_inspect=mutate, **kwargs)
        prepared = executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                    limits=self.limits)
        result = executor.run(prepared, timeout_seconds=120)
        return result, runner, sim, prepared

    def test_each_missing_or_weakened_effective_capability_blocks_before_start(self):
        mounts = lambda change: (lambda original: change(copy.deepcopy(original)))
        cases = [
            ('read_only_root_false', _mutate(host={'ReadonlyRootfs': False}), 'read_only_root'),
            ('read_only_root_missing', _mutate(host={'ReadonlyRootfs': _DELETE}), 'read_only_root'),
            ('root_user', _mutate(config={'User': '0:0'}), 'nonroot_user'),
            ('root_user_name', _mutate(config={'User': 'root'}), 'nonroot_user'),
            ('user_missing', _mutate(config={'User': _DELETE}), 'nonroot_user'),
            ('capdrop_empty', _mutate(host={'CapDrop': []}), 'drop_all_capabilities'),
            ('capdrop_other', _mutate(host={'CapDrop': ['CHOWN']}), 'drop_all_capabilities'),
            ('capadd_sys_admin', _mutate(host={'CapAdd': ['SYS_ADMIN']}), 'no_added_capabilities'),
            ('capadd_missing', _mutate(host={'CapAdd': _DELETE}), 'no_added_capabilities'),
            ('no_new_priv_missing', _mutate(host={'SecurityOpt': []}), 'no_new_privileges'),
            ('seccomp_unconfined', _mutate(host={
                'SecurityOpt': ['no-new-privileges:true', 'seccomp=unconfined']}), 'seccomp'),
            ('seccomp_custom', _mutate(host={
                'SecurityOpt': ['no-new-privileges:true', 'seccomp=profile=/tmp/evil.json']}), 'seccomp'),
            ('network_bridge', _mutate(host={'NetworkMode': 'bridge'}), 'no_network'),
            ('network_host', _mutate(host={'NetworkMode': 'host'}), 'no_network'),
            ('network_missing', _mutate(host={'NetworkMode': _DELETE}), 'no_network'),
            ('ipc_host', _mutate(host={'IpcMode': 'host'}), 'ipc_namespace'),
            ('ipc_shareable', _mutate(host={'IpcMode': 'shareable'}), 'ipc_namespace'),
            ('pid_host', _mutate(host={'PidMode': 'host'}), 'pid_namespace'),
            ('pid_container', _mutate(host={'PidMode': 'container:abc'}), 'pid_namespace'),
            ('uts_host', _mutate(host={'UTSMode': 'host'}), 'uts_namespace'),
            ('userns_host', _mutate(host={'UsernsMode': 'host'}), 'user_namespace'),
            ('cgroupns_host', _mutate(host={'CgroupnsMode': 'host'}), 'cgroup_namespace'),
            ('cgroupns_missing', _mutate(host={'CgroupnsMode': _DELETE}), 'cgroup_namespace'),
            ('privileged_true', _mutate(host={'Privileged': True}), 'no_privileged'),
            ('privileged_missing', _mutate(host={'Privileged': _DELETE}), 'no_privileged'),
            ('devices_present', _mutate(host={'Devices': [{'PathOnHost': '/dev/kmsg'}]}), 'no_devices'),
            ('devices_missing', _mutate(host={'Devices': _DELETE}), 'no_devices'),
            ('device_requests_present', _mutate(host={'DeviceRequests': [{'Driver': 'nvidia'}]}),
             'no_device_requests'),
            ('runtime_custom', _mutate(host={'Runtime': 'evil-runtime'}), 'runtime'),
            ('runtime_missing', _mutate(host={'Runtime': _DELETE}), 'runtime'),
            ('socket_extra_mount', _mutate(mounts=mounts(lambda items: items + [{
                'Type': 'bind', 'Source': '/var/run/docker.sock',
                'Destination': '/var/run/docker.sock', 'RW': True}])), 'no_docker_socket'),
            ('host_bind', _mutate(host={'Binds': ['/home/alice:/host']}), 'no_host_binds'),
            ('socket_bind', _mutate(host={'Binds': ['/var/run/docker.sock:/var/run/docker.sock']}),
             'no_docker_socket'),
            ('extra_volume_mount', _mutate(mounts=mounts(lambda items: items + [{
                'Type': 'volume', 'Name': 'other', 'Source': '/var/lib/docker/volumes/x',
                'Destination': '/other', 'RW': True}])), 'no_extra_mounts'),
            ('snapshot_mount_rw', _mutate(mounts=mounts(lambda items: [
                dict(items[0], RW=True)])), 'readonly_snapshot_mount'),
            ('snapshot_mount_other_source', _mutate(mounts=mounts(lambda items: [
                dict(items[0], Source='/home/alice')])), 'readonly_snapshot_mount'),
            ('snapshot_mount_missing', _mutate(mounts=[]), 'readonly_snapshot_mount'),
            ('tmpfs_tmp_missing', _mutate(tmpfs={'/tmp': _DELETE}), 'tmpfs_tmp_bounded'),
            ('tmpfs_work_missing', _mutate(tmpfs={'/work': _DELETE}), 'tmpfs_work_bounded'),
            ('tmpfs_tmp_unbounded', _top_apply(_with_tmp_size('/tmp', self.tmp_bytes + 1)),
             'tmpfs_tmp_bounded'),
            ('tmpfs_work_over_total', _top_apply(_with_tmp_size('/work', self.work_bytes + 1)),
             'tmpfs_work_bounded'),
            ('tmpfs_tmp_exec', _top_apply(_without_tmp_option('/tmp', 'noexec')),
             'tmpfs_noexec_tmp'),
            ('tmpfs_tmp_nosuid_removed', _top_apply(_without_tmp_option('/tmp', 'nosuid')),
             'tmpfs_tmp_bounded'),
            ('tmpfs_work_noexec', _mutate(tmpfs={'/work': f'rw,nosuid,nodev,noexec,size={self.work_bytes},mode=0700,uid=65532,gid=65532'}),
             'tmpfs_work_bounded'),
            ('tmpfs_extra_dir', _mutate(tmpfs={'/etc': f'rw,nosuid,nodev,size=4096'}),
             'tmpfs_extra_mounts'),
            ('tmpfs_missing_map', _mutate(host={'Tmpfs': None}), 'tmpfs_tmp_bounded'),
            ('pids_zero', _mutate(host={'PidsLimit': 0}), 'pids_limit'),
            ('pids_too_high', _mutate(host={'PidsLimit': self.limits.max_processes + 1}), 'pids_limit'),
            ('pids_none', _mutate(host={'PidsLimit': None}), 'pids_limit'),
            ('memory_zero', _mutate(host={'Memory': 0}), 'memory_limit'),
            ('memory_too_high', _mutate(host={'Memory': self.limits.memory_bytes + 1}), 'memory_limit'),
            ('memory_missing', _mutate(host={'Memory': _DELETE}), 'memory_limit'),
            ('memory_swap_unlimited', _mutate(host={'MemorySwap': -1}), 'memory_swap_limit'),
            ('memory_swap_missing', _mutate(host={'MemorySwap': _DELETE}), 'memory_swap_limit'),
            ('cpu_zero', _mutate(host={'NanoCpus': 0}), 'cpu_limit'),
            ('cpu_too_high', _mutate(host={'NanoCpus': (self.limits.cpu_count + 1) * 10 ** 9}),
             'cpu_limit'),
            ('cpu_missing', _mutate(host={'NanoCpus': _DELETE}), 'cpu_limit'),
        ]
        for name, mutate, expected in cases:
            with self.subTest(case=name):
                result, runner, sim, prepared = self.run_case(mutate)
                self.assertFalse(result['ok'])
                self.assertEqual(result['status'], 'BLOCKED')
                self.assertEqual(result['code'], 'ISOLATION_UNVERIFIED')
                self.assertEqual(result['outcome'], 'BLOCKED')
                self.assertFalse(result['started'])
                self.assertEqual(result['cleanup'], 'CLEAN')
                self.assertEqual(result['resource_ids'], [CONTAINER_ID])
                self.assertEqual(result['remaining_resource_ids'], [])
                self.assertIn(expected, result['missing'])
                kinds = runner.subcommands()
                self.assertIn('create', kinds)
                self.assertNotIn('start', kinds)
                self.assertNotIn('wait', kinds)
                self.assertEqual(sim.rm_targets, [CONTAINER_ID])
                self.assertEqual(sim.kill_signal, None)
                self.assertEqual(sim.containers, {})
                self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(result))

    def test_isolation_mismatch_cleanup_failure_still_never_starts_and_reconciles(self):
        mutate = _mutate(host={'ReadonlyRootfs': False})
        executor, runner, sim = make_docker(mutate_inspect=mutate, fail_rm=1)
        prepared = executor.prepare(frozen_plan(), snapshot_dir=str(self.snapshot_dir),
                                    limits=self.limits)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'ISOLATION_UNVERIFIED')
        self.assertFalse(result['started'])
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertNotIn('start', runner.subcommands())
        self.assertIn(CONTAINER_ID, sim.containers)
        reconciled = executor.reconcile(prepared.job_id)
        self.assertEqual(reconciled['status'], 'BLOCKED')
        self.assertEqual(reconciled['code'], 'ISOLATION_UNVERIFIED')
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'], [])
        self.assertEqual(sim.containers, {})
        self.assertNotIn('start', runner.subcommands())
        # A fresh executor has no in-memory ownership record and must not guess.
        fresh, fresh_runner, _fresh_sim = make_docker()
        unknown = fresh.reconcile(prepared.job_id)
        self.assertEqual(unknown['code'], 'UNKNOWN_JOB')
        self.assertEqual(fresh_runner.calls, [])


def _top_apply(function):
    def apply(doc):
        function(doc)
    return apply


APPROVED_TESTS = {
    'example-integration': 'tests/approved/test_integration.c',
    'example-unit': 'tests/approved/test_unit.c',
}


class SpyRunner:
    """Fake runner that only records; any Docker interaction is observable."""

    def __init__(self):
        self.calls = []

    def run(self, argv, *, timeout):
        self.calls.append((tuple(argv), timeout))
        raise AssertionError('no runner call is allowed in this case')


class FakeAuthority:
    """Minimal fake authority for checking the service calling contract."""

    def __init__(self, result=None, lease=None):
        self.calls = []
        self._result = result
        self._lease = lease
        self.canceled = []
        self.finished = []
        self.project_slots = {}

    def acquire_project_slot(self, project_id, *, holder_token, job_id,
                             run_id, plan_id):
        slot = {'state': 'ACTIVE', 'generation': 1,
                'holder_token': holder_token, 'job_id': job_id,
                'run_id': run_id, 'plan_id': plan_id, 'lease_id': None}
        self.project_slots[project_id] = slot
        return copy.deepcopy(slot)

    def bind_project_slot(self, project_id, *, holder_token, generation,
                          job_id=None, lease_id=None):
        slot = self.project_slots[project_id]
        if job_id is not None:
            slot['job_id'] = job_id
        if lease_id is not None:
            slot['lease_id'] = lease_id
        slot['holder_token'] = holder_token
        slot['generation'] = generation
        return copy.deepcopy(slot)

    def release_project_slot(self, project_id, *, holder_token, generation):
        slot = self.project_slots[project_id]
        if (slot['holder_token'] != holder_token
                or slot['generation'] != generation):
            raise RuntimeError('stale project slot')
        slot['state'] = 'RELEASED'
        return copy.deepcopy(slot)

    def authorize(self, plan, action, principal, now, **kwargs):
        self.calls.append({'plan': copy.deepcopy(plan), 'action': action,
                           'principal': principal, 'now': now, **copy.deepcopy(kwargs)})
        if self._result is None:
            return {'decision': 'NEED_AUTHORIZATION', 'reason': 'GRANT_REQUIRED'}
        return copy.deepcopy(self._result)

    def get_lease(self, lease_id):
        if self._lease is None:
            return None
        return copy.deepcopy(self._lease)

    def cancel_lease(self, lease_id):
        self.canceled.append(lease_id)
        return True

    def finish_lease(self, lease_id):
        self.finished.append(lease_id)
        return True


class FakeAuthorityError(FakeAuthority):
    def authorize(self, plan, action, principal, now, **kwargs):
        raise RuntimeError('SECRET_RAW_DIAGNOSTIC authority exploded')


class HostExecutor(ex.Executor):
    backend = 'host'
    synthetic = False
    owner_token = 'host'

    def probe(self):
        return {'ok': True, 'status': 'READY', 'code': None}

    def prepare(self, plan, *, snapshot_dir, limits):
        raise AssertionError('host backend must never be called')

    def run(self, prepared, *, timeout_seconds=None):
        raise AssertionError('host backend must never be called')

    def cancel(self, job_id):
        raise AssertionError('host backend must never be called')

    def reconcile(self, job_id):
        raise AssertionError('host backend must never be called')


class SharedWorkspaceCapacityTests(TempWorkspaceMixin, unittest.TestCase):
    def setUp(self):
        self.make_temp()
        self.persist_snapshot()
        from tools.controller import recipes as recipe_module
        from tools.controller import workspace as workspace_module
        self.recipes = recipe_module
        self.workspace_module = workspace_module
        self.plan = frozen_plan(test_ids=['synthetic_example_test'])
        self.limits = effective_limits()
        jobs_dir = self.run_dir / 'execution' / 'jobs'
        jobs_dir.mkdir(parents=True, mode=0o700)
        os.chmod(self.run_dir / 'execution', 0o700)
        os.chmod(jobs_dir, 0o700)
        self.ws_root = jobs_dir / 'workspaces'
        self.ws = workspace_module.BuildWorkspace.create(
            self.ws_root, job_id='job-' + 'b' * 32,
            plan_id=self.plan.plan_id, run_id=self.plan.run_id,
            owner_token=OWNER)
        self.addCleanup(self.ws.cleanup)

    def prepare(self, executor):
        return executor.prepare_recipe(
            self.plan, snapshot_dir=str(self.snapshot_dir),
            limits=self.limits, recipe=self.recipes.BUILTIN_RECIPE,
            phase='build', workspace_dir=str(self.ws.path))

    def test_shared_workspace_without_verified_capacity_provider_never_creates(self):
        # The directory has broad container-writable mode bits, but filesystem
        # permissions and ownership are not evidence of a byte quota.
        self.assertEqual(os.stat(self.ws.path).st_mode & 0o777, 0o777)
        executor, runner, sim = make_docker(workspace_capacity=None)
        with self.assertRaises(ex.ExecutorError) as caught:
            self.prepare(executor)
        self.assertEqual(caught.exception.code, 'WORKSPACE_CAPACITY_UNVERIFIED')
        self.assertEqual(runner.calls, [])
        self.assertNotIn('create', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_claim_must_match_inode_and_mount_identity(self):
        base = workspace_capacity_provider()

        def wrong_identity(*, workspace, limits):
            claim = base(workspace=workspace, limits=limits)
            claim['ino'] += 1
            return claim

        executor, runner, sim = make_docker(
            workspace_capacity=wrong_identity)
        with self.assertRaises(ex.ExecutorError) as caught:
            self.prepare(executor)
        self.assertEqual(caught.exception.code, 'WORKSPACE_CAPACITY_UNVERIFIED')
        self.assertEqual(runner.calls, [])
        self.assertNotIn('create', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_plus_tmpfs_exact_limit_runs_each_step(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        executor, runner, sim = make_docker(
            workspace_capacity=workspace_capacity_provider(
                limit_bytes=exact_work))
        prepared = self.prepare(executor)
        self.assertGreater(len(prepared.steps), 1)
        record = executor._jobs[prepared.job_id]
        self.assertEqual(record['workspace_limit_bytes'], exact_work)
        calls = []
        original_build = executor._build_create_argv

        def spy(*args, **kwargs):
            calls.append(kwargs.get('workspace_limit_bytes'))
            return original_build(*args, **kwargs)

        executor._build_create_argv = spy
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'COMPLETED', result)
        self.assertTrue(result['ok'])
        self.assertEqual(calls, [exact_work] * len(prepared.steps))
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_one_byte_over_total_blocks_before_create(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        over_work = self.limits.temp_disk_bytes - tmp_bytes + 1
        executor, runner, sim = make_docker(
            workspace_capacity=workspace_capacity_provider(
                limit_bytes=over_work))
        with self.assertRaises(ex.ExecutorError) as caught:
            self.prepare(executor)
        self.assertEqual(caught.exception.code, 'WORKSPACE_CAPACITY_EXCEEDS_LIMIT')
        self.assertEqual(runner.calls, [])
        self.assertNotIn('create', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_revoked_after_prepare_blocks_before_create(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        base = workspace_capacity_provider(limit_bytes=exact_work)
        state = {'revoked': False}

        def provider(*, workspace, limits):
            if state['revoked']:
                raise RuntimeError('quota backend unavailable')
            return base(workspace=workspace, limits=limits)

        executor, runner, sim = make_docker(workspace_capacity=provider)
        prepared = self.prepare(executor)
        state['revoked'] = True
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'BLOCKED', result)
        self.assertEqual(result['code'], 'WORKSPACE_CAPACITY_UNVERIFIED')
        self.assertNotIn('create', runner.subcommands())
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_raised_after_first_step_blocks_next_step(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        base = workspace_capacity_provider(limit_bytes=exact_work)
        calls = [0]

        def provider(*, workspace, limits):
            calls[0] += 1
            claim = base(workspace=workspace, limits=limits)
            if calls[0] > 3:
                claim['limit_bytes'] = exact_work + 1
            return claim

        executor, runner, sim = make_docker(workspace_capacity=provider)
        prepared = self.prepare(executor)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'BLOCKED', result)
        self.assertEqual(result['code'], 'WORKSPACE_CAPACITY_EXCEEDS_LIMIT')
        self.assertEqual(runner.subcommands().count('create'), 1)
        self.assertEqual(runner.subcommands().count('start'), 1)
        self.assertEqual(runner.subcommands().count('wait'), 1)
        self.assertEqual(sim.containers, {})

    def test_shared_workspace_revoked_after_inspect_cleans_unstarted_container(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        base = workspace_capacity_provider(limit_bytes=exact_work)
        calls = [0]

        def provider(*, workspace, limits):
            calls[0] += 1
            if calls[0] >= 3:
                return {'verified': False}
            return base(workspace=workspace, limits=limits)

        executor, runner, sim = make_docker(workspace_capacity=provider)
        prepared = self.prepare(executor)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'BLOCKED', result)
        self.assertEqual(result['code'], 'WORKSPACE_CAPACITY_UNVERIFIED')
        self.assertEqual(runner.subcommands().count('create'), 1)
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_provider_delay_at_precreate_is_rechecked_before_create(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        base = workspace_capacity_provider(limit_bytes=exact_work)
        state = {'calls': 0, 'now': NOW}

        def provider(*, workspace, limits):
            state['calls'] += 1
            if state['calls'] == 2:
                state['now'] = NOW + 3601
            return base(workspace=workspace, limits=limits)

        executor, runner, sim = make_docker(workspace_capacity=provider)
        executor.set_clock(lambda: state['now'])
        prepared = self.prepare(executor)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'TIMEOUT', result)
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertEqual(state['calls'], 2)
        self.assertNotIn('create', runner.subcommands())
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_provider_delay_at_prestart_is_rechecked_before_start(self):
        tmp_bytes = max(1, min(db.MAX_TMP_BYTES,
                               self.limits.temp_disk_bytes // 4))
        exact_work = self.limits.temp_disk_bytes - tmp_bytes
        base = workspace_capacity_provider(limit_bytes=exact_work)
        state = {'calls': 0, 'now': NOW}

        def provider(*, workspace, limits):
            state['calls'] += 1
            if state['calls'] == 3:
                state['now'] = NOW + 3601
            return base(workspace=workspace, limits=limits)

        executor, runner, sim = make_docker(workspace_capacity=provider)
        executor.set_clock(lambda: state['now'])
        prepared = self.prepare(executor)
        result = executor.run(prepared, timeout_seconds=120)
        self.assertEqual(result['status'], 'TIMEOUT', result)
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertEqual(state['calls'], 3)
        self.assertEqual(runner.subcommands().count('create'), 1)
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})


class ControllerServiceTests(TempWorkspaceMixin, unittest.TestCase):
    def setUp(self):
        self.make_temp()
        # Task-1 plan persistence creates the private execution directory.
        (self.run_dir / 'execution').mkdir(mode=0o700)
        self.persist_snapshot()
        self.plan_dict = sample_plan_dict()
        self.plan_id = ep.plan_id(self.plan_dict)
        ep.persist_plan(self.run_dir, self.plan_dict)
        self.authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        self.approved = dict(APPROVED_TESTS)
        self.ledger_path = self.run_dir / 'execution' / 'ledger.json'

    def issue(self, authority=None, **kwargs):
        authority = self.authority if authority is None else authority
        options = dict(principal=PRINCIPAL, actions=['build', 'test'],
                       issued_at=ISSUED, expires_at=EXPIRES)
        options.update(kwargs)
        return authority.issue_grant(self.plan_dict, **options)

    def make_service(self, executor=None, authority=None, **kwargs):
        if authority is None:
            authority = self.authority
        if executor is None:
            executor = ex.SyntheticExecutor()
        options = dict(
            run_dir=self.run_dir, workspace_root=self.workspace,
            authority=authority, executor=executor,
            approved_tests=self.approved, admin_max=admin_policy(),
            host_capacity=host_capacity())
        options.update(kwargs)
        if 'clock' not in kwargs:
            options['clock'] = lambda: NOW
        return ControllerService(**options)

    def run_service(self, service, *, intent='test', mode='auto', gate=None,
                    lease_id=None, now=NOW, principal=PRINCIPAL, request=None):
        if request is None:
            request = {'plan_id': self.plan_id, 'intent': intent}
        if gate is None:
            gate = gate_request(mode)
        return service.execute(request, principal=principal, now=now, mode=mode,
                               gate_request=gate, lease_id=lease_id)

    def test_host_or_arbitrary_executor_backend_is_rejected(self):
        for backend in (HostExecutor(), object(), 'host', 42):
            with self.subTest(backend=type(backend).__name__):
                with self.assertRaises(ControllerError) as caught:
                    self.make_service(executor=backend)
                self.assertEqual(caught.exception.code, 'UNTRUSTED_EXECUTOR')

        class SneakyDocker(db.DockerExecutor):
            pass

        fake = ScriptedRunner(lambda argv, timeout, runner: failed())
        with self.assertRaises(ControllerError) as caught:
            self.make_service(executor=SneakyDocker(runner=fake))
        self.assertEqual(caught.exception.code, 'UNTRUSTED_EXECUTOR')

    def test_invalid_service_configuration_and_approved_test_catalog_fail_closed(self):
        cases = [
            dict(approved_tests=None),
            dict(approved_tests={'../escape': 'tests/approved/test_unit.c'}),
            dict(approved_tests={'example-unit': '../outside.c'}),
            dict(approved_tests={'example-unit': '/etc/passwd'}),
            dict(approved_tests={'example-unit': 'tests//approved/test_unit.c'}),
            dict(approved_tests={'example-unit': ''}),
            dict(approved_tests=['example-unit']),
            dict(clock='not-callable'),
            dict(clock=None),
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ControllerError) as caught:
                    self.make_service(**overrides)
                self.assertEqual(caught.exception.code, 'INVALID_SERVICE_CONFIGURATION')

    def test_service_accepts_only_plan_id_and_intent_from_request_payload(self):
        for request in (
                None, 'execute', [], {}, {'plan_id': self.plan_id},
                {'intent': 'test'}, {'plan_id': self.plan_id, 'intent': 'test', 'command': 'id'},
                {'plan_id': self.plan_id, 'intent': 'test', 'grant': {'decision': 'ALLOW'}},
                {'plan_id': self.plan_id, 'intent': 'test', 'principal': 'alice'},
                {'plan_id': self.plan_id, 'intent': 'test', 'lease_id': 'lease-' + 'a' * 32},
                {'plan_id': self.plan_id, 'intent': 'test', 'backend': 'host'},
                {'plan_id': self.plan_id, 'intent': 'test', 'gate_request': gate_request()},
                {'plan_id': 'not-a-plan', 'intent': 'test'},
                {'plan_id': self.plan_id, 'intent': 'pull_image'},
                {'plan_id': self.plan_id, 'intent': 'host_direct'},
                {'plan_id': self.plan_id, 'intent': 123},
        ):
            with self.subTest(request=request):
                authority = FakeAuthority()
                service = self.make_service(authority=authority)
                result = service.execute(request, principal=PRINCIPAL, now=NOW)
                self.assertFalse(result['ok'])
                self.assertEqual(result['code'], 'INVALID_REQUEST')
                self.assertFalse(result['executed'])
                self.assertEqual(authority.calls, [])
                self.assertFalse(os.path.lexists(self.ledger_path))

    def test_missing_approval_returns_need_authorization_and_starts_nothing(self):
        fake = ScriptedRunner(lambda argv, timeout, runner: failed())
        docker = db.DockerExecutor(runner=fake, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(executor=docker)
        for mode in ('auto', 'interactive'):
            with self.subTest(mode=mode):
                result = self.run_service(service, mode=mode)
                self.assertFalse(result['ok'])
                self.assertEqual(result['status'], 'NEED_AUTHORIZATION')
                self.assertEqual(result['code'], 'GRANT_REQUIRED')
                self.assertFalse(result['executed'])
                self.assertFalse(result['started'])
                self.assertIsNone(result['job_id'])
                self.assertEqual(result['resource_ids'], [])
                self.assertEqual(fake.calls, [])
                self.assertFalse(os.path.lexists(self.ledger_path))
                dumped = json.dumps(result)
                self.assertNotIn('success', result)

    def test_old_execution_gate_is_an_independent_layered_requirement(self):
        for mode, gate, expected_status, expected_code in (
            ('auto', None, 'BLOCKED', 'EXECUTION_GATE_REQUIRED'),
            ('auto', gate_request('auto', isolation_verified=False), 'BLOCKED', 'ISOLATION_UNVERIFIED'),
            ('auto', gate_request('auto', test_available=False), 'NO_TEST_AVAILABLE', 'NO_TEST_ENTRY'),
            ('auto', gate_request('auto', environment='host', authorized=True),
             'BLOCKED', 'HOST_EXECUTION_FORBIDDEN'),
            ('interactive', {**gate_request('interactive', authorized=False), 'mode': 'AUTO'},
             'NEED_AUTHORIZATION', 'USER_CONFIRMATION_REQUIRED'),
        ):
            with self.subTest(mode=mode, gate=gate):
                authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
                self.issue(authority)
                fake = ScriptedRunner(lambda argv, timeout, runner: failed())
                docker = db.DockerExecutor(runner=fake, command=('/bin/true',), owner_token=OWNER)
                service = self.make_service(executor=docker, authority=authority)
                result = service.execute({'plan_id': self.plan_id, 'intent': 'test'},
                                         principal=PRINCIPAL, now=NOW, mode=mode,
                                         gate_request=gate)
                self.assertFalse(result['ok'])
                self.assertEqual(result['status'], expected_status)
                self.assertEqual(result['code'], expected_code)
                self.assertFalse(result['executed'])
                self.assertEqual(fake.calls, [])
                self.assertFalse(os.path.lexists(self.ledger_path))

    def test_interactive_mode_with_explicit_host_confirmation_executes_once(self):
        self.issue()
        service = self.make_service()
        result = self.run_service(service, mode='interactive',
                                  gate=gate_request('interactive', authorized=True))
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertEqual(result['budget']['outcome'], 'COMPLETED')

    def test_fake_authority_receives_stored_plan_and_intent_not_request_extras(self):
        lease = {'lease_id': 'lease-' + 'a' * 32, 'status': 'ACTIVE',
                 'plan_digest': self.plan_id}
        authority = FakeAuthority(result={
            'decision': 'NEED_AUTHORIZATION', 'reason': 'PLAN_CHANGED',
            'lease_id': 'lease-' + 'a' * 32})
        service = self.make_service(authority=authority)
        request = {'plan_id': self.plan_id, 'intent': 'build'}
        gate = gate_request('auto')
        result = service.execute(request, principal='trusted-user', now=NOW,
                                 mode='auto', gate_request=gate)
        self.assertEqual(result['status'], 'NEED_AUTHORIZATION')
        self.assertEqual(result['code'], 'PLAN_CHANGED')
        self.assertFalse(result['executed'])
        self.assertEqual(len(authority.calls), 1)
        call = authority.calls[0]
        self.assertEqual(call['plan'], self.plan_dict)
        self.assertEqual(call['action'], 'build')
        self.assertEqual(call['principal'], 'trusted-user')
        self.assertEqual(call['now'], NOW)
        self.assertEqual(call['mode'], 'auto')
        self.assertEqual(call['gate_request'], gate)
        self.assertEqual(call['lease_id'], None)
        self.assertFalse(os.path.lexists(self.ledger_path))

    def test_synthetic_success_is_explicitly_simulated_and_finishes_lease_once(self):
        self.issue()
        service = self.make_service()
        result = self.run_service(service)
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertIsNone(result['code'])
        self.assertEqual(result['backend'], 'synthetic')
        self.assertTrue(result['synthetic'])
        self.assertTrue(result['simulated'])
        self.assertEqual(result['enforcement'], 'NONE_SYNTHETIC')
        self.assertFalse(result['executed'])
        self.assertFalse(result['executed_real'])
        self.assertFalse(result['started'])
        self.assertEqual(result['plan_id'], self.plan_id)
        self.assertEqual(result['intent'], 'test')
        self.assertEqual(result['lease_id'], result['lease_id'])
        self.assertRegex(result['lease_id'], r'^lease-[0-9a-f]{32}$')
        self.assertRegex(result['job_id'], r'^job-[0-9a-f]{32}$')
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['budget']['attempt_number'], 1)
        self.assertEqual(result['budget']['outcome'], 'COMPLETED')
        self.assertTrue(result['budget']['finalized'])
        self.assertFalse(result.get('success', False))
        lease = self.authority.get_lease(result['lease_id'])
        self.assertEqual(lease['status'], 'FINISHED')
        ledger = eb.BudgetLedger.load(self.run_dir, workspace_root=self.workspace)
        snapshot = ledger.snapshot()
        self.assertEqual(snapshot['status'], 'FINISHED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})
        # Same grant replay is denied and starts no new attempt.
        replay = self.run_service(service)
        self.assertFalse(replay['ok'])
        self.assertEqual(replay['status'], 'NEED_AUTHORIZATION')
        self.assertEqual(replay['code'], 'GRANT_ALREADY_CONSUMED')
        self.assertFalse(replay['executed'])
        self.assertIsNone(replay['job_id'])
        self.assertEqual(ledger.snapshot()['attempts']['total'], 1)

    def test_snapshot_tamper_blocks_before_docker_and_closes_lease(self):
        self.issue()
        artifact = self.snapshot_dir
        os.chmod(artifact / 'README.md', 0o644)
        (artifact / 'README.md').write_bytes(b'# tampered\n')
        os.chmod(artifact / 'README.md', 0o444)
        fake = ScriptedRunner(lambda argv, timeout, runner: failed())
        executor = db.DockerExecutor(runner=fake, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'SNAPSHOT_TAMPERED')
        self.assertFalse(result['executed'])
        self.assertEqual(fake.calls, [])
        self.assertFalse(os.path.lexists(self.ledger_path))
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')

    def test_approved_test_catalog_must_match_immutable_plan_and_snapshot(self):
        # Plan contains an ID absent from the trusted approved test catalog.
        self.issue()
        self.approved = {'example-unit': 'tests/approved/test_unit.c'}
        fake = ScriptedRunner(lambda argv, timeout, runner: failed())
        executor = db.DockerExecutor(runner=fake, command=('/bin/true',), owner_token=OWNER)
        result = self.run_service(self.make_service(executor=executor))
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'TEST_NOT_APPROVED')
        self.assertEqual(fake.calls, [])
        self.assertFalse(os.path.lexists(self.ledger_path))
        # Approved ID points to a file that is not a regular entry in snapshot.
        self.authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        self.issue()
        self.approved = dict(APPROVED_TESTS)
        self.approved['example-unit'] = 'tests/approved/not-present.c'
        result = self.run_service(self.make_service(executor=executor))
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'TEST_FILE_NOT_IN_SNAPSHOT')
        self.assertEqual(fake.calls, [])

    def test_probe_failure_blocks_with_fixed_code_and_no_prepare_or_container(self):
        self.issue()
        info = info_document(SecurityOptions=['name=seccomp,profile=builtin'])
        executor, runner, sim = make_docker(info=info)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'DOCKER_ISOLATION_UNVERIFIED')
        self.assertFalse(result['executed'])
        self.assertEqual(runner.subcommands(), ['version', 'info'])
        self.assertEqual(sim.containers, {})
        self.assertFalse(os.path.lexists(self.ledger_path))
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')

    def test_budget_gates_are_checked_by_service_before_prepare_and_run(self):
        # Missing finite caps: the service blocks before any prepare/run.
        self.issue()
        admin = admin_policy()
        del admin['max_processes']
        del admin['temp_disk_bytes']
        result = self.run_service(self.make_service(admin_max=admin))
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'LIMITS_BLOCKED')
        self.assertFalse(result['executed'])
        fields = {(gap['code'], gap['field']) for gap in result['gaps']}
        self.assertIn(('MISSING_LIMIT', 'max_processes'), fields)
        self.assertIn(('MISSING_LIMIT', 'temp_disk_bytes'), fields)
        self.assertFalse(os.path.lexists(self.ledger_path))
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')
        # Invalid (non-positive) caps map to a fixed code without raw echo.
        self.authority = ApprovalAuthority(backend=InMemoryApprovalBackend())
        self.issue()
        bad_admin = admin_policy(temp_disk_bytes=0)
        result = self.run_service(self.make_service(admin_max=bad_admin))
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'INVALID_LIMIT')
        self.assertFalse(result['executed'])
        self.assertFalse(os.path.lexists(self.ledger_path))
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')

    def test_docker_service_clamps_limits_to_probe_observed_capacity_and_verifies(self):
        self.issue()
        info = info_document(NCPU=2, MemTotal=4 * GIB)
        executor, runner, sim = make_docker(info=info)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'COMPLETED')
        self.assertIsNone(result['code'])
        self.assertEqual(result['backend'], 'docker')
        self.assertFalse(result['synthetic'])
        self.assertTrue(result['simulated'])
        self.assertFalse(result['executed'])
        self.assertFalse(result['executed_real'])
        self.assertTrue(result['started'])
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['budget']['outcome'], 'COMPLETED')
        self.assertTrue(result['budget']['finalized'])
        create = [argv for argv in runner.commands() if argv[:2] == ('docker', 'create')][0]
        self.assertEqual(arg_value(create, '--cpus'), '2')
        self.assertEqual(arg_value(create, '--memory'), str(4 * GIB))
        self.assertEqual(arg_value(create, '--memory-swap'), str(4 * GIB))
        self.assertEqual(result['budget']['limits']['cpu_count'], 2)
        self.assertEqual(result['budget']['limits']['memory_bytes'], 4 * GIB)
        self.assertEqual(sim.wait_timeout, 600)
        self.assertEqual(sim.containers, {})
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'FINISHED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['limits']['cpu_count'], 2)
        self.assertEqual(snapshot['limits']['memory_bytes'], 4 * GIB)
        self.assertEqual(snapshot['status'], 'FINISHED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})

    def test_service_never_echoes_raw_executor_or_authority_diagnostics(self):
        self.issue()
        executor, runner, sim = make_docker(fail_create=True)
        result = self.run_service(self.make_service(executor=executor))
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CREATE_FAILED')
        self.assertEqual(result['code'], 'CREATE_FAILED')
        self.assertTrue(result['retryable'])
        dumped = json.dumps(result)
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', dumped)
        self.assertNotIn('/etc/shadow', dumped)
        # Authority raising raw diagnostics is mapped to a fixed code.
        service = self.make_service(authority=FakeAuthorityError())
        failed_auth = self.run_service(service)
        self.assertEqual(failed_auth['status'], 'BLOCKED')
        self.assertEqual(failed_auth['code'], 'APPROVAL_UNAVAILABLE')
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(failed_auth))
        self.assertFalse(failed_auth['executed'])

    def test_recoverable_create_failure_can_retry_under_same_active_lease(self):
        self.issue()
        executor, runner, sim = make_docker(fail_create=True)
        service = self.make_service(executor=executor)
        first = self.run_service(service, intent='test')
        self.assertFalse(first['ok'])
        self.assertEqual(first['status'], 'CREATE_FAILED')
        self.assertEqual(first['code'], 'CREATE_FAILED')
        self.assertTrue(first['retryable'])
        self.assertFalse(first['executed'])
        lease_id = first['lease_id']
        self.assertEqual(self.authority.get_lease(lease_id)['status'], 'ACTIVE')
        first_ledger = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(first_ledger['status'], 'ACTIVE')
        self.assertEqual(first_ledger['attempts'], {'total': 1, 'build': 0, 'test': 1})
        self.assertEqual(first_ledger['last_outcomes']['test'], 'INFRASTRUCTURE_ERROR')
        self.assertEqual(first_ledger['retries']['test'], 0)
        # Same lease retry now succeeds; no second grant is consumed.
        sim.fail_create = False
        second = self.run_service(service, intent='test', lease_id=lease_id)
        self.assertTrue(second['ok'])
        self.assertEqual(second['status'], 'COMPLETED')
        self.assertEqual(second['lease_id'], lease_id)
        self.assertTrue(second['budget']['retry'])
        self.assertEqual(second['budget']['attempt_number'], 2)
        self.assertEqual(second['budget']['outcome'], 'COMPLETED')
        self.assertFalse(second['retryable'])
        self.assertEqual(self.authority.get_lease(lease_id)['status'], 'FINISHED')
        final_ledger = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(final_ledger['status'], 'FINISHED')
        self.assertEqual(final_ledger['attempts'], {'total': 2, 'build': 0, 'test': 2})
        self.assertEqual(final_ledger['retries']['test'], 1)
        self.assertEqual(sim.containers, {})
        # A further retry of the finished lease is denied without any job.
        third = self.run_service(service, intent='test', lease_id=lease_id)
        self.assertFalse(third['ok'])
        self.assertEqual(third['status'], 'NEED_AUTHORIZATION')
        self.assertIn(third['code'], ('LEASE_FINISHED', 'LEASE_FINISHED_REASON'))

    def test_timeout_is_not_retried_and_closes_budget_and_lease_terminal(self):
        self.issue()
        service = self.make_service(executor=ex.SyntheticExecutor(outcome='TIMEOUT'))
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['synthetic'])
        self.assertFalse(result['executed'])
        self.assertEqual(result['budget']['outcome'], 'TIMED_OUT')
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})
        retry = self.run_service(service, lease_id=result['lease_id'])
        self.assertFalse(retry['ok'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])

    def test_assertion_failure_is_not_retried(self):
        self.issue()
        executor, runner, sim = make_docker(exit_code=3)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'EXECUTION_FAILED')
        self.assertEqual(result['code'], 'NONZERO_EXIT')
        self.assertEqual(result['exit_code'], 3)
        self.assertFalse(result['retryable'])
        self.assertEqual(result['budget']['outcome'], 'TEST_FAILED')
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'FINISHED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'FINISHED')
        retry = self.run_service(service, lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])

    def test_cleanup_pending_is_terminal_for_lease_and_reconciles_only_owned(self):
        self.issue()
        executor, runner, sim = make_docker(fail_rm=1)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'CLEANUP_FAILED')
        self.assertEqual(result['outcome'], 'COMPLETED')
        self.assertFalse(result['retryable'])
        self.assertEqual(result['remaining_resource_ids'], [CONTAINER_ID])
        self.assertEqual(result['budget']['outcome'], 'COMPLETED')
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')
        slot = self.authority.get_project_slot(self.plan_dict['project_id'])
        self.assertEqual(slot['state'], 'ACTIVE')
        self.assertEqual(slot['job_id'], result['job_id'])
        reconciled = service.reconcile(result['job_id'])
        self.assertTrue(reconciled['reconciled'])
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(reconciled['remaining_resource_ids'], [])
        self.assertEqual(sim.rm_targets, [CONTAINER_ID, CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'RELEASED')

    def test_build_intent_uses_build_attempt_accounting(self):
        self.issue()
        service = self.make_service()
        result = self.run_service(service, intent='build')
        self.assertTrue(result['ok'])
        self.assertEqual(result['intent'], 'build')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 1, 'test': 0})

    def test_budget_denial_before_executor_produces_no_job(self):
        # Grant expires before lease can be opened: approval is still valid at
        # NOW (issued_at < now < expires_at) but authority lease expiry==NOW?
        # Instead a conflicting ledger bound to another plan/lease blocks.
        self.issue()
        service = self.make_service()
        first = self.run_service(service)
        self.assertTrue(first['ok'])
        # Manually reopen a fresh grant, but tamper ledger binding by using a
        # second plan ID with distinct test subset in same run.
        other_plan = sample_plan_dict(test_ids=['example-unit'])
        ep.persist_plan(self.run_dir, other_plan)
        self.authority.issue_grant(other_plan, principal=PRINCIPAL,
                                   actions=['build', 'test'],
                                   issued_at=ISSUED, expires_at=EXPIRES)
        executor, runner, sim = make_docker()
        service2 = self.make_service(executor=executor)
        result = service2.execute(
            {'plan_id': ep.plan_id(other_plan), 'intent': 'test'},
            principal=PRINCIPAL, now=NOW, mode='auto', gate_request=gate_request())
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'LEDGER_CONFLICT')
        self.assertFalse(result['executed'])
        self.assertEqual(runner.subcommands(), ['version', 'info'])
        self.assertEqual(sim.containers, {})
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')

    def test_executor_isolation_mismatch_blocks_without_start_and_closes_attempt(self):
        self.issue()

        def weaken(doc):
            doc['HostConfig']['ReadonlyRootfs'] = False

        executor, runner, sim = make_docker(mutate_inspect=weaken)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'ISOLATION_UNVERIFIED')
        self.assertEqual(result['outcome'], 'BLOCKED')
        self.assertFalse(result['started'])
        self.assertFalse(result['retryable'])
        self.assertIn('read_only_root', result['missing'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertEqual(result['budget']['outcome'], 'POLICY_DENIED')
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'], 'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})
        self.assertEqual(snapshot['last_outcomes']['test'], 'POLICY_DENIED')
        kinds = runner.subcommands()
        self.assertIn('create', kinds)
        self.assertNotIn('start', kinds)
        self.assertNotIn('wait', kinds)
        self.assertEqual(sim.rm_targets, [CONTAINER_ID])
        self.assertEqual(sim.containers, {})
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(result))

    def test_service_ambiguous_create_timeout_is_terminal_pending_not_retryable(self):
        self.issue()
        sim = DockerSimulator()
        original = sim.handle

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                raise db.RunnerTimeout('create deadline exceeded')
            return original(argv, timeout, runner)

        runner = ScriptedRunner(handler)
        executor = db.DockerExecutor(
            runner=runner, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(executor=executor)
        result = self.run_service(service, intent='test')
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CLEANUP_PENDING')
        self.assertEqual(result['code'], 'OWNERSHIP_UNVERIFIED')
        self.assertEqual(result['outcome'], 'CREATE_FAILED')
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        self.assertEqual(len(result['remaining_resource_ids']), 1)
        self.assertEqual(sim.rm_targets, [])
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(result))
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertIsNone(snapshot['active_attempt'])
        creates = [argv for argv in runner.commands() if argv[:2] == ('docker', 'create')]
        retry = self.run_service(service, intent='test',
                                 lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'BLOCKED')
        self.assertEqual(retry['code'], 'PROJECT_SLOT_BUSY')
        slot = self.authority.get_project_slot(self.plan_dict['project_id'])
        self.assertEqual(slot['state'], 'ACTIVE')
        self.assertEqual(slot['job_id'], result['job_id'])
        self.assertFalse(retry['executed'])
        creates_after = [argv for argv in runner.commands()
                         if argv[:2] == ('docker', 'create')]
        self.assertEqual(len(creates_after), len(creates))
        self.assertNotIn('start', runner.subcommands())

    def test_service_cancel_during_blocked_start_cannot_retry_or_leave_lease_active(self):
        self.issue()
        sim = DockerSimulator()
        original = sim.handle
        entered = threading.Event()
        release = threading.Event()
        holder = {}

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'create'):
                for index, token in enumerate(argv):
                    if (token == '--label' and index + 1 < len(argv)
                            and argv[index + 1].startswith(db.LABEL_JOB + '=')):
                        holder['job_id'] = argv[index + 1].split('=', 1)[1]
                return original(argv, timeout, runner)
            if argv[:2] == ('docker', 'start'):
                entered.set()
                if not release.wait(5):
                    raise AssertionError('start gate was not released')
                return failed('start failed after cancellation')
            return original(argv, timeout, runner)

        runner = ScriptedRunner(handler)
        executor = db.DockerExecutor(
            runner=runner, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(executor=executor)

        def invoke():
            try:
                holder['result'] = self.run_service(service, intent='test')
            except BaseException as exc:
                holder['error'] = exc

        thread = threading.Thread(target=invoke)
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            cancel = service.cancel(holder['job_id'])
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertEqual(cancel['status'], 'CLEANUP_PENDING')
        self.assertFalse(cancel['ok'])
        self.assertEqual(cancel['cleanup'], 'CLEANUP_PENDING')
        result = holder['result']
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CANCELED')
        self.assertEqual(result['code'], 'CANCELED')
        self.assertEqual(result['outcome'], 'CANCELED')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertFalse(result['started'])
        self.assertEqual(result['remaining_resource_ids'], [])
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())
        self.assertNotIn('wait', runner.subcommands())
        creates = [argv for argv in runner.commands()
                   if argv[:2] == ('docker', 'create')]
        retry = self.run_service(service, intent='test',
                                 lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        creates_after = [argv for argv in runner.commands()
                         if argv[:2] == ('docker', 'create')]
        self.assertEqual(len(creates_after), len(creates))

    def test_service_start_timeout_is_not_retryable_and_closes_lease(self):
        self.issue()
        sim = DockerSimulator()
        original = sim.handle

        def handler(argv, timeout, runner):
            if argv[:2] == ('docker', 'start'):
                original(argv, timeout, runner)
                raise db.RunnerTimeout('start deadline exceeded')
            return original(argv, timeout, runner)

        runner = ScriptedRunner(handler)
        executor = db.DockerExecutor(
            runner=runner, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(executor=executor)
        result = self.run_service(service, intent='test')
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'START_FAILED')
        self.assertEqual(result['code'], 'START_UNVERIFIED')
        self.assertEqual(result['outcome'], 'START_FAILED')
        self.assertEqual(result['outcome_code'], 'START_UNVERIFIED')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        self.assertNotEqual(result['budget']['outcome'], 'INFRASTRUCTURE_ERROR')
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertIsNone(snapshot['active_attempt'])
        self.assertEqual(sim.containers, {})
        self.assertEqual(sim.running, set())
        creates = [argv for argv in runner.commands()
                   if argv[:2] == ('docker', 'create')]
        retry = self.run_service(service, intent='test',
                                 lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        creates_after = [argv for argv in runner.commands()
                         if argv[:2] == ('docker', 'create')]
        self.assertEqual(len(creates_after), len(creates))

    def test_service_budget_remaining_failure_aborts_before_executor_run(self):
        self.issue()
        executor, runner, sim = make_docker()
        service = self.make_service(executor=executor)
        with mock.patch.object(eb.BudgetLedger, 'remaining',
                               side_effect=RuntimeError('SECRET_RAW_DIAGNOSTIC remaining')):
            result = self.run_service(service, intent='test')
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'BUDGET_UNAVAILABLE')
        self.assertFalse(result['executed'])
        self.assertFalse(result['started'])
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(result))
        kinds = runner.subcommands()
        self.assertNotIn('create', kinds)
        self.assertNotIn('start', kinds)
        self.assertNotIn('wait', kinds)
        self.assertEqual(sim.containers, {})
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertIsNone(snapshot['active_attempt'])
        # The refreshed pre-reservation deadline check now fails before an
        # attempt is reserved, so no attempt is charged or recorded.
        self.assertEqual(snapshot['attempts'], {'total': 0, 'build': 0, 'test': 0})
        self.assertIsNone(snapshot['last_outcomes']['test'])
        retry = self.run_service(service, intent='test',
                                 lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        self.assertNotIn('create', runner.subcommands())

    def test_service_zero_remaining_budget_never_guesses_one_second_timeout(self):
        self.issue()
        executor, runner, sim = make_docker()
        service = self.make_service(executor=executor)
        with mock.patch.object(eb.BudgetLedger, 'remaining', return_value=0):
            result = self.run_service(service, intent='test')
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'BUDGET_EXHAUSTED')
        self.assertFalse(result['executed'])
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        kinds = runner.subcommands()
        self.assertNotIn('create', kinds)
        self.assertNotIn('start', kinds)
        self.assertNotIn('wait', kinds)
        self.assertEqual(sim.containers, {})
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertIsNone(snapshot['active_attempt'])

    def test_duplicate_overlapping_retry_cannot_cancel_active_attempt_lease(self):
        self.issue()
        entered = threading.Event()
        release = threading.Event()

        def on_wait(container_id, sim, timeout):
            entered.set()
            if not release.wait(5):
                raise AssertionError('wait gate was not released')
            return ok('0\n')

        executor, runner, sim = make_docker(on_wait=on_wait)
        service = self.make_service(executor=executor)
        holder = {}
        original_authorize = self.authority.authorize

        def recording_authorize(*args, **kwargs):
            decision = original_authorize(*args, **kwargs)
            if isinstance(decision, dict) and decision.get('decision') == 'ALLOW':
                holder['lease_id'] = decision.get('lease_id')
            return decision

        def invoke():
            try:
                holder['first'] = self.run_service(service, intent='test')
            except BaseException as exc:
                holder['error'] = exc

        with mock.patch.object(self.authority, 'authorize',
                               side_effect=recording_authorize):
            thread = threading.Thread(target=invoke)
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
                lease_id = holder['lease_id']
                second = self.run_service(service, intent='test',
                                          lease_id=lease_id)
                self.assertEqual(self.authority.get_lease(lease_id)['status'],
                                 'ACTIVE')
                active_ledger = eb.BudgetLedger.load(
                    self.run_dir, workspace_root=self.workspace).snapshot()
                self.assertEqual(active_ledger['status'], 'ACTIVE')
                self.assertIsNotNone(active_ledger['active_attempt'])
            finally:
                release.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', holder)
        self.assertFalse(second['ok'])
        self.assertEqual(second['status'], 'BLOCKED')
        self.assertEqual(second['code'], 'ATTEMPT_IN_PROGRESS')
        self.assertFalse(second['executed'])
        self.assertFalse(second['retryable'])
        self.assertFalse(second['lease_closed'])
        first = holder['first']
        self.assertTrue(first['ok'])
        self.assertEqual(first['status'], 'COMPLETED')
        self.assertEqual(first['lease_id'], lease_id)
        self.assertEqual(self.authority.get_lease(lease_id)['status'], 'FINISHED')
        final_ledger = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(final_ledger['status'], 'FINISHED')
        self.assertEqual(final_ledger['attempts'], {'total': 1, 'build': 0, 'test': 1})
        self.assertEqual(sim.containers, {})
        kinds = runner.subcommands()
        self.assertEqual(kinds.count('create'), 1)
        self.assertEqual(kinds.count('start'), 1)
        self.assertEqual(kinds.count('wait'), 1)

    def test_service_retryable_false_when_no_retry_is_allowed(self):
        plan_zero = sample_plan_dict(limits={**standard_limits(), 'test_retries': 0})
        self.plan_dict = plan_zero
        self.plan_id = ep.plan_id(plan_zero)
        ep.persist_plan(self.run_dir, plan_zero)
        self.issue()
        executor, runner, sim = make_docker(fail_create=True)
        service = self.make_service(executor=executor,
                                    admin_max=admin_policy(test_retries=0))
        result = self.run_service(service, intent='test')
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 'CREATE_FAILED')
        self.assertEqual(result['code'], 'CREATE_FAILED')
        self.assertEqual(result['cleanup'], 'NOT_APPLICABLE')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        self.assertEqual(result['budget']['limits']['test_retries'], 0)
        self.assertEqual(self.authority.get_lease(result['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts'], {'total': 1, 'build': 0, 'test': 1})
        creates = [argv for argv in runner.commands()
                   if argv[:2] == ('docker', 'create')]
        retry = self.run_service(service, intent='test',
                                 lease_id=result['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        creates_after = [argv for argv in runner.commands()
                         if argv[:2] == ('docker', 'create')]
        self.assertEqual(len(creates_after), len(creates))
        self.assertEqual(sim.containers, {})

    def test_service_retryable_false_after_last_permitted_retry_fails(self):
        plan_one = sample_plan_dict(limits={**standard_limits(), 'test_retries': 1})
        self.plan_dict = plan_one
        self.plan_id = ep.plan_id(plan_one)
        ep.persist_plan(self.run_dir, plan_one)
        self.issue()
        executor, runner, sim = make_docker(fail_create=True)
        service = self.make_service(executor=executor,
                                    admin_max=admin_policy(test_retries=1))
        first = self.run_service(service, intent='test')
        self.assertEqual(first['status'], 'CREATE_FAILED')
        self.assertTrue(first['retryable'])
        self.assertEqual(self.authority.get_lease(first['lease_id'])['status'],
                         'ACTIVE')
        second = self.run_service(service, intent='test',
                                  lease_id=first['lease_id'])
        self.assertEqual(second['status'], 'CREATE_FAILED')
        self.assertFalse(second['retryable'])
        self.assertTrue(second['lease_closed'])
        self.assertEqual(self.authority.get_lease(first['lease_id'])['status'],
                         'CANCELED')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts'], {'total': 2, 'build': 0, 'test': 2})
        self.assertEqual(snapshot['retries']['test'], 1)
        retry = self.run_service(service, intent='test',
                                 lease_id=first['lease_id'])
        self.assertEqual(retry['status'], 'NEED_AUTHORIZATION')
        self.assertFalse(retry['executed'])
        self.assertEqual(sim.containers, {})

    def test_service_denied_pre_probe_results_do_not_claim_docker_enforcement(self):
        executor, runner, sim = make_docker()
        service = self.make_service(executor=executor)
        missing = self.run_service(service, intent='test')
        self.assertEqual(missing['status'], 'NEED_AUTHORIZATION')
        self.assertEqual(missing['enforcement'], 'NOT_VERIFIED')
        self.assertNotEqual(missing['enforcement'],
                            'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        self.assertEqual(runner.calls, [])
        self.issue()
        info = info_document(SecurityOptions=['name=seccomp,profile=builtin'])
        blocked_executor, blocked_runner, _sim = make_docker(info=info)
        probe = blocked_executor.probe()
        self.assertEqual(probe['status'], 'BLOCKED')
        self.assertEqual(probe['enforcement'], 'NOT_VERIFIED')
        service = self.make_service(executor=blocked_executor)
        blocked = self.run_service(service)
        self.assertEqual(blocked['status'], 'BLOCKED')
        self.assertEqual(blocked['code'], 'DOCKER_ISOLATION_UNVERIFIED')
        self.assertEqual(blocked['enforcement'], 'NOT_VERIFIED')
        self.assertNotEqual(blocked['enforcement'],
                            'DOCKER_DAEMON_AND_CONTAINER_CONFIG')
        self.assertEqual(_sim.containers, {})
        self.assertNotIn('create', blocked_runner.subcommands())


    def test_service_invalid_clock_grants_nothing(self):
        self.issue()
        executor = ex.SyntheticExecutor()
        service = self.make_service(
            executor=executor, clock=lambda: 'not-a-trusted-time')
        result = self.run_service(service, intent='test', now=NOW)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'CLOCK_UNAVAILABLE')
        self.assertFalse(result['executed'])
        self.assertEqual(executor._records, {})

    def test_service_preparation_crossing_deadline_never_starts(self):
        self.issue(expires_at=NOW + 100_000)
        clock = [NOW]
        executor = ex.SyntheticExecutor()
        original_prepare = executor.prepare
        run_calls = []

        def prepare(*args, **kwargs):
            prepared = original_prepare(*args, **kwargs)
            clock[0] = NOW + 3600
            return prepared

        def run(*args, **kwargs):
            run_calls.append((args, kwargs))
            return original_run(*args, **kwargs)

        original_run = executor.run
        executor.prepare = prepare
        executor.run = run
        service = self.make_service(executor=executor, clock=lambda: clock[0])
        result = self.run_service(service, intent='test', now=NOW)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'BUDGET_EXHAUSTED')
        self.assertEqual(run_calls, [])
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['attempts'],
                         {'total': 0, 'build': 0, 'test': 0})
        self.assertEqual(snapshot['status'], 'CANCELED')

    def _clocked_docker_service(self, after_call):
        clock = {'now': NOW}
        sim = DockerSimulator()
        base_handle = sim.handle

        def handle(argv, timeout, runner):
            result = base_handle(argv, timeout, runner)
            after_call(argv, clock)
            return result

        runner = ScriptedRunner(handle)
        executor = db.DockerExecutor(
            runner=runner, command=('/bin/true',), owner_token=OWNER)
        service = self.make_service(
            executor=executor, clock=lambda: clock['now'])
        return service, runner, sim, clock

    def test_docker_clock_jump_after_create_prevents_start(self):
        self.issue(expires_at=NOW + 600)

        def after_call(argv, clock):
            if argv[:2] == ('docker', 'create'):
                clock['now'] = NOW + 601

        service, runner, sim, _clock = self._clocked_docker_service(after_call)
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertFalse(result['started'])
        self.assertFalse(result['executed'])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts']['test'], 1)

    def test_docker_clock_jump_after_inspect_prevents_start(self):
        self.issue(expires_at=NOW + 600)
        inspected = [False]

        def after_call(argv, clock):
            if (not inspected[0]
                    and argv[:3] == ('docker', 'inspect', '--type')):
                inspected[0] = True
                clock['now'] = NOW + 601

        service, runner, sim, _clock = self._clocked_docker_service(after_call)
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertFalse(result['started'])
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_docker_wait_receives_remaining_trusted_timeout(self):
        self.issue(expires_at=NOW + 600)

        def after_call(argv, clock):
            if argv[:2] == ('docker', 'start'):
                clock['now'] += 250
            elif argv[:2] == ('docker', 'wait'):
                clock['now'] = NOW + 601

        service, runner, sim, _clock = self._clocked_docker_service(after_call)
        result = self.run_service(service, intent='test')
        self.assertEqual(sim.wait_timeout, 350)
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertTrue(result['started'])
        self.assertEqual(sim.containers, {})
        self.assertIn('wait', runner.subcommands())

    def test_docker_deadline_is_not_restarted_at_executor_entry(self):
        self.issue(expires_at=NOW + 600)
        service, runner, sim, clock = self._clocked_docker_service(
            lambda _argv, _clock: None)
        original_run = service._executor.run

        def run_entry(prepared, **kwargs):
            clock['now'] = NOW + 601
            return original_run(prepared, **kwargs)

        service._executor.run = run_entry
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertEqual(result['code'], 'TIMEOUT')
        self.assertNotIn('create', runner.subcommands())
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())
        self.assertEqual(sim.containers, {})

    def test_service_finish_clock_failure_blocks_success(self):
        self.issue()

        class FlippingClock:
            def __init__(self):
                self.fail_once = False

            def __call__(self):
                if self.fail_once:
                    self.fail_once = False
                    return None
                return NOW

        clock = FlippingClock()
        executor = ex.SyntheticExecutor()
        original_run = executor.run

        def run(*args, **kwargs):
            result = original_run(*args, **kwargs)
            clock.fail_once = True
            return result

        executor.run = run
        service = self.make_service(executor=executor, clock=clock)
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'CLOCK_UNAVAILABLE')
        self.assertFalse(result['ok'])
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts']['test'], 1)

    def test_service_finish_clock_failure_suppresses_retry(self):
        self.issue()

        class FlippingClock:
            def __init__(self):
                self.fail_once = False

            def __call__(self):
                if self.fail_once:
                    self.fail_once = False
                    return None
                return NOW

        clock = FlippingClock()
        executor = ex.SyntheticExecutor(outcome='CREATE_FAILED')
        original_run = executor.run

        def run(*args, **kwargs):
            result = original_run(*args, **kwargs)
            clock.fail_once = True
            return result

        executor.run = run
        service = self.make_service(executor=executor, clock=clock)
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'CLOCK_UNAVAILABLE')
        self.assertFalse(result['retryable'])
        self.assertTrue(result['lease_closed'])
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertEqual(snapshot['status'], 'CANCELED')
        self.assertEqual(snapshot['attempts']['test'], 1)

    def test_service_project_slot_busy_blocks_before_authorization(self):
        self.issue()
        service = self.make_service()
        holder = 'slot-' + 'a' * 32
        acquired = self.authority.acquire_project_slot(
            self.plan_dict['project_id'], holder_token=holder,
            job_id='job-' + 'd' * 32, run_id='other-run',
            plan_id=self.plan_id)
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'PROJECT_SLOT_BUSY')
        self.assertFalse(result['executed'])
        self.assertIsNone(result['lease_id'])
        self.assertEqual(service.executor._records, {})
        self.authority.release_project_slot(
            self.plan_dict['project_id'], holder_token=holder,
            generation=acquired['generation'])
        allowed = self.run_service(service, intent='test')
        self.assertEqual(allowed['status'], 'COMPLETED', allowed)

    def test_service_missing_project_slot_api_blocks_without_execution(self):
        self.issue()
        real = self.authority

        class NoSlotAuthority:
            def __getattr__(self, name):
                if name in (
                        'acquire_project_slot', 'release_project_slot',
                        'bind_project_slot', 'get_project_slot'):
                    raise AttributeError(name)
                return getattr(real, name)

        executor = ex.SyntheticExecutor()
        service = self.make_service(
            executor=executor, authority=NoSlotAuthority())
        result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'PROJECT_SLOT_UNAVAILABLE')
        self.assertFalse(result['executed'])
        self.assertIsNone(result['lease_id'])
        self.assertEqual(executor._records, {})
        self.assertFalse(os.path.lexists(self.ledger_path))

    def test_service_transient_plan_read_failure_never_retries_without_slot(self):
        self.issue()
        executor = ex.SyntheticExecutor()
        service = self.make_service(executor=executor)
        holder = 'slot-' + 'b' * 32
        acquired = self.authority.acquire_project_slot(
            self.plan_dict['project_id'], holder_token=holder,
            job_id='job-' + 'e' * 32, run_id='other-run',
            plan_id=self.plan_id)
        original = service._resolve_plan
        with mock.patch.object(
                service, '_resolve_plan',
                side_effect=[OSError('transient read failure'),
                             original(self.plan_id)]) as patched:
            result = self.run_service(service, intent='test')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['code'], 'PLAN_INVALID')
        self.assertEqual(patched.call_count, 1)
        self.assertEqual(executor._records, {})
        self.assertFalse(result['executed'])
        slot = self.authority.get_project_slot(self.plan_dict['project_id'])
        self.assertEqual(slot['state'], 'ACTIVE')
        self.assertEqual(slot['holder_token'], holder)
        self.assertEqual(slot['generation'], acquired['generation'])

    def test_service_slot_held_when_attempt_finalization_fails(self):
        self.issue()
        service = self.make_service()
        with mock.patch.object(
                eb.BudgetLedger, 'finish_attempt',
                side_effect=OSError('injected attempt finalization failure')):
            result = self.run_service(service, intent='test')
        self.assertFalse(result['budget']['finalized'])
        self.assertEqual(result['cleanup'], 'CLEAN')
        slot = self.authority.get_project_slot(self.plan_dict['project_id'])
        self.assertEqual(slot['state'], 'ACTIVE')
        snapshot = eb.BudgetLedger.load(
            self.run_dir, workspace_root=self.workspace).snapshot()
        self.assertIsNotNone(snapshot['active_attempt'])

    def test_service_reconcile_holds_slot_if_ledger_cannot_be_read(self):
        self.issue()
        executor, runner, sim = make_docker(fail_rm=1)
        service = self.make_service(executor=executor)
        result = self.run_service(service)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'ACTIVE')
        with mock.patch.object(
                eb.BudgetLedger, 'load',
                side_effect=OSError('injected ledger read failure')):
            reconciled = service.reconcile(result['job_id'])
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(sim.containers, {})
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'ACTIVE')
        again = service.reconcile(result['job_id'])
        self.assertEqual(again['cleanup'], 'CLEAN')
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'RELEASED')

    def test_service_reconcile_in_other_run_cannot_release_foreign_slot(self):
        self.issue()
        executor, runner, sim = make_docker(fail_rm=1)
        service = self.make_service(executor=executor)
        with mock.patch.object(
                eb.BudgetLedger, 'finish_attempt',
                side_effect=OSError('injected attempt finalization failure')):
            result = self.run_service(service)
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'ACTIVE')
        other_run_dir = self.root / 'other-run'
        other_run_dir.mkdir(mode=0o700)
        other = self.make_service(executor=executor)
        other._run_dir = other_run_dir
        reconciled = other.reconcile(result['job_id'])
        self.assertEqual(reconciled['cleanup'], 'CLEAN')
        self.assertEqual(sim.containers, {})
        self.assertEqual(
            self.authority.get_project_slot(
                self.plan_dict['project_id'])['state'], 'ACTIVE')


def make_controller_v2_response(request_bytes, **fields):
    """Echo protocol-v2 request identity, then apply test-specific fields."""
    request = json.loads(request_bytes.decode('utf-8'))
    response = {
        'schema_version': cc.CLIENT_SCHEMA_VERSION,
        'request_id': request.get('request_id'),
        'operation': request.get('operation'),
        'status': 'READY', 'ok': False, 'executed': False,
    }
    if request.get('operation') in ('execute', 'cancel'):
        response['plan_id'] = request.get('plan_id')
        if 'run_id' in request:
            response['run_id'] = request['run_id']
    if request.get('operation') == 'execute':
        if 'intent' in request:
            response['intent'] = request['intent']
        if 'finding_id' in request:
            response['finding_ids'] = [request['finding_id']]
    response.update(fields)
    return (json.dumps(response, sort_keys=True) + '\n').encode('utf-8')


class LocalFakeControllerServer:
    """One-shot local AF_UNIX fake controller; no TCP/UDP/network involved."""

    def __init__(self, response_bytes, *, directory):
        self.response_bytes = response_bytes
        self.directory = directory
        self.path = os.path.join(directory, 'c.sock')
        self.received = []
        self.errors = []
        self.server = None
        self.thread = None

    def __enter__(self):
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.settimeout(3)
        self.server.bind(self.path)
        self.server.listen(1)

        def serve():
            try:
                conn, _addr = self.server.accept()
                with conn:
                    conn.settimeout(3)
                    data = b''
                    while b'\n' not in data and len(data) < 65536:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.received.append(data)
                    if callable(self.response_bytes):
                        response = self.response_bytes(data)
                    else:
                        response = self.response_bytes
                    conn.sendall(response)
            except (socket.timeout, TimeoutError):
                pass
            except Exception as exc:  # collected for assertion, never exposed to client
                self.errors.append(exc)

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.thread.join(timeout=4)
        self.server.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass
        return False


class ControllerClientTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rtcctl', ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plan_id = 'a' * 64
        self.workspace = self.root / 'project'
        self.workspace.mkdir()

    def test_absent_endpoint_returns_structured_unavailable_and_never_executes(self):
        client = cc.ControllerClient(None)
        with mock.patch.object(cc.socket, 'socket',
                               side_effect=AssertionError('socket must not be touched')):
            for operation, kwargs in (
                ('status', {}),
                ('execute', {'plan_id': self.plan_id, 'intent': 'test'}),
                ('cancel', {'plan_id': self.plan_id}),
            ):
                with self.subTest(operation=operation):
                    result = client.request(operation, **kwargs)
                    self.assertIsInstance(result, dict)
                    self.assertFalse(result['ok'])
                    self.assertEqual(result['status'], 'UNAVAILABLE')
                    self.assertEqual(result['code'], 'CONTROLLER_UNAVAILABLE')
                    self.assertFalse(result['executed'])
                    self.assertFalse(result['available'])
                    self.assertEqual(result['operation'], operation)
                    self.assertIsNone(result['response'])
                    self.assertNotIn('success', result)
        self.assertEqual(client.status()['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertEqual(client.execute(self.plan_id, 'test')['executed'], False)
        self.assertEqual(client.cancel(self.plan_id)['executed'], False)

    def test_missing_or_non_socket_or_symlink_endpoint_is_unavailable_without_fallback(self):
        missing = str(self.root / 'missing.sock')
        client = cc.ControllerClient(missing, timeout=0.2)
        result = client.execute(self.plan_id, 'test')
        self.assertEqual(result['status'], 'UNAVAILABLE')
        self.assertEqual(result['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertFalse(result['executed'])
        regular = self.root / 'regular.sock'
        regular.write_bytes(b'not a socket')
        unsafe = cc.ControllerClient(str(regular), timeout=0.2).status()
        self.assertFalse(unsafe['ok'])
        self.assertEqual(unsafe['status'], 'UNAVAILABLE')
        self.assertEqual(unsafe['code'], 'CONTROLLER_ENDPOINT_UNAVAILABLE')
        self.assertFalse(unsafe['executed'])
        # Symlink alias to a real fake socket is refused before connect.
        with LocalFakeControllerServer(b'{"schema_version":1,"status":"READY","executed":false}\n',
                                       directory=str(self.root)) as server:
            alias = self.root / 'alias.sock'
            os.symlink(server.path, alias)
            result = cc.ControllerClient(str(alias), timeout=0.5).status()
            self.assertEqual(result['status'], 'UNAVAILABLE')
            self.assertEqual(result['code'], 'CONTROLLER_ENDPOINT_UNAVAILABLE')
            self.assertFalse(result['executed'])
            self.assertIn(b'"operation":"status"', server.received[0] if server.received else b'"operation":"status"')
        self.assertEqual(server.errors, [])

    def test_unapproved_or_malformed_endpoints_fail_closed(self):
        invalid = [
            'tcp://127.0.0.1:2375', 'http://127.0.0.1:8080', 'https://example.invalid/',
            'ssh://host/socket', 'unix:///tmp/rtc-controller.sock', 'fd://3',
            'relative.sock', './controller.sock', '', b'/tmp/x', 123, None,
        ]
        for endpoint in invalid:
            if endpoint is None:
                continue
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(cc.ControllerClientError) as caught:
                    cc.ControllerClient(endpoint)
                self.assertIn(caught.exception.code,
                              ('INVALID_ENDPOINT', 'UNSUPPORTED_ENDPOINT'))
        for bad in ('/tmp/bad\npath', '/tmp/bad\x00path', '/tmp/../escape.sock',
                    '/' + 'a' * 200):
            with self.subTest(bad=bad):
                with self.assertRaises(cc.ControllerClientError) as caught:
                    cc.ControllerClient(bad)
                self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT')
        with self.assertRaises(cc.ControllerClientError) as caught:
            cc.ControllerClient('/tmp/rtc-approved.sock', timeout=0)
        self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT_CONFIGURATION')
        with self.assertRaises(cc.ControllerClientError) as caught:
            cc.ControllerClient(str(self.workspace / 'controller.sock'),
                                workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT')
        self.assertFalse(os.path.lexists(self.workspace / 'controller.sock'))

    def test_workspace_exclusion_rejects_case_variants_and_alias_ancestors(self):
        workspace_text = str(self.workspace)
        case_variants = {
            workspace_text.upper() + '/controller.sock',
            workspace_text.swapcase() + '/controller.sock',
            workspace_text + '/NESTED/controller.sock',
        }
        for endpoint in sorted(case_variants):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(cc.ControllerClientError) as caught:
                    cc.ControllerClient(endpoint, workspace_root=self.workspace)
                self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT')
        alias = self.root / 'workspace-alias'
        os.symlink(self.workspace, alias)
        with self.assertRaises(cc.ControllerClientError) as caught:
            cc.ControllerClient(str(alias / 'controller.sock'),
                                workspace_root=self.workspace)
        self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT')
        # An endpoint that is an ancestor of the workspace is excluded too.
        nested_workspace = self.root / 'outer' / 'inner' / 'project'
        nested_workspace.mkdir(parents=True)
        with self.assertRaises(cc.ControllerClientError) as caught:
            cc.ControllerClient(str(self.root / 'outer' / 'inner'),
                                workspace_root=nested_workspace)
        self.assertEqual(caught.exception.code, 'INVALID_ENDPOINT')
        # A normalized sibling outside the workspace remains acceptable.
        sibling = cc.ControllerClient(str(self.root / 'elsewhere.sock'),
                                      workspace_root=self.workspace)
        self.assertEqual(sibling.endpoint, str(self.root / 'elsewhere.sock'))

    def test_request_validation_rejects_commands_extra_fields_and_bad_operations(self):
        client = cc.ControllerClient(None)
        for operation, kwargs in (
            ('execute', {'plan_id': self.plan_id, 'intent': 'test', 'command': 'id'}),
            ('execute', {'plan_id': self.plan_id, 'intent': 'test', 'principal': 'alice'}),
            ('execute', {'plan_id': self.plan_id, 'intent': 'pull_image'}),
            ('execute', {'plan_id': 'not-hex', 'intent': 'test'}),
            ('execute', {'intent': 'test'}),
            ('status', {'plan_id': self.plan_id}),
            ('cancel', {}),
            ('cancel', {'plan_id': self.plan_id, 'intent': 'test'}),
            ('host_direct', {}),
            ('execute', {'plan_id': self.plan_id + '\n', 'intent': 'test'}),
        ):
            with self.subTest(operation=operation, kwargs=kwargs):
                with self.assertRaises(cc.ControllerClientError) as caught:
                    client.request(operation, **kwargs)
                self.assertEqual(caught.exception.code, 'INVALID_REQUEST')

    def test_safe_local_socket_status_and_execute_send_only_closed_plan_id_intent(self):
        fields = {
            'status': 'NEED_AUTHORIZATION', 'code': 'GRANT_REQUIRED',
            'ok': False, 'executed': False, 'job_id': None,
        }
        with LocalFakeControllerServer(
                lambda data: make_controller_v2_response(data, **fields),
                directory=str(self.root)) as server:
            client = cc.ControllerClient(server.path, timeout=3)
            status = client.status()
            self.assertEqual(
                status,
                json.loads(make_controller_v2_response(
                    server.received[0], **fields)))
            request = json.loads(server.received[0].decode('utf-8'))
            self.assertEqual(set(request),
                             {'schema_version', 'operation', 'request_id'})
            self.assertEqual(request['schema_version'], 2)
            self.assertEqual(request['operation'], 'status')
            self.assertRegex(request['request_id'], r'^req-[0-9a-f]{32}$')
            self.assertTrue(server.received[0].endswith(b'\n'))
        self.assertEqual(server.errors, [])
        with LocalFakeControllerServer(
                lambda data: make_controller_v2_response(data, **fields),
                directory=str(self.root)) as server:
            client = cc.ControllerClient(server.path, timeout=3)
            result = client.execute(self.plan_id, 'test')
            self.assertEqual(
                result,
                json.loads(make_controller_v2_response(
                    server.received[0], **fields)))
            request = json.loads(server.received[0].decode('utf-8'))
            self.assertEqual(request['schema_version'], 2)
            self.assertEqual(request['operation'], 'execute')
            self.assertEqual(request['plan_id'], self.plan_id)
            self.assertEqual(request['intent'], 'test')
            self.assertEqual(set(request), {
                'schema_version', 'operation', 'request_id',
                'plan_id', 'intent'})
            self.assertNotIn('principal', request)
            self.assertNotIn('grant', request)
            self.assertNotIn('command', request)
            self.assertNotIn(self.root.as_posix().encode('utf-8'), server.received[0])
        self.assertEqual(server.errors, [])
        with LocalFakeControllerServer(
                lambda data: make_controller_v2_response(data, **fields),
                directory=str(self.root)) as server:
            client = cc.ControllerClient(server.path, timeout=3)
            client.cancel(self.plan_id)
            request = json.loads(server.received[0].decode('utf-8'))
            self.assertEqual(request['schema_version'], 2)
            self.assertEqual(request['operation'], 'cancel')
            self.assertEqual(request['plan_id'], self.plan_id)
            self.assertEqual(set(request), {
                'schema_version', 'operation', 'request_id', 'plan_id'})
        self.assertEqual(server.errors, [])

    def test_malformed_oversized_or_untrustworthy_response_fails_without_echo(self):
        bad_responses = [
            b'not-json SECRET_RAW_DIAGNOSTIC\n',
            b'{"schema_version":1,"status":"COMPLETED","executed":true,"executed":false}\n',
            b'{"schema_version":1,"status":"COMPLETED"}\n',
            b'{"schema_version":1,"status":"COMPLETED","executed":"yes"}\n',
            b'{"schema_version":2,"status":"COMPLETED","executed":false}\n',
            b'[]\n',
            b'\xff\xfe\n',
            b'{"schema_version":1,"status":"COMPLETED","executed":true,"extra":{"raw":"SECRET_RAW_DIAGNOSTIC"}} trailing\n',
            b'{"schema_version":1,"status":"COMPLETED","executed":true}\n' + b'x' * (cc.MAX_RESPONSE_BYTES + 10),
        ]
        for index, wire in enumerate(bad_responses):
            with self.subTest(index=index):
                with LocalFakeControllerServer(wire, directory=str(self.root)) as server:
                    result = cc.ControllerClient(server.path, timeout=3).execute(self.plan_id, 'test')
                    self.assertFalse(result['ok'])
                    self.assertIn(result['code'], (
                        'CONTROLLER_PROTOCOL_ERROR',
                        'CONTROLLER_RESPONSE_TOO_LARGE'))
                    self.assertEqual(result['status'], 'UNKNOWN')
                    self.assertIsNone(result['executed'])
                    self.assertTrue(result['reconciliation_required'])
                    self.assertFalse(result['reconciled'])
                    self.assertIsNone(result['response'])
                    self.assertNotIn('SECRET_RAW_DIAGNOSTIC', json.dumps(result))
                # Server may report BrokenPipe when client stops reading huge response.
        with LocalFakeControllerServer(b'{"schema_version":1,"status":"READY","executed":false}\n',
                                       directory=str(self.root)) as server:
            # A silent/stalled server maps to structured unavailable by timeout.
            def stall(data):
                import time
                time.sleep(0.5)
                return server.response_bytes
            server.response_bytes = stall
            result = cc.ControllerClient(server.path, timeout=0.05).status()
            self.assertEqual(result['status'], 'UNAVAILABLE')
            self.assertEqual(result['code'], 'CONTROLLER_UNAVAILABLE')
            self.assertFalse(result['executed'])

    def test_connection_refused_is_unsent_but_accepted_disconnect_is_unknown(self):
        refused_path = self.root / 'refused.sock'
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(refused_path))
        listener.close()
        try:
            refused = cc.ControllerClient(
                str(refused_path), timeout=1).execute(self.plan_id, 'test')
        finally:
            os.unlink(refused_path)
        self.assertEqual(refused['status'], 'UNAVAILABLE')
        self.assertEqual(refused['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertIs(refused['executed'], False)
        self.assertFalse(refused['reconciliation_required'])
        with LocalFakeControllerServer(b'', directory=str(self.root)) as server:
            result = cc.ControllerClient(
                server.path, timeout=1).execute(self.plan_id, 'test')
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertEqual(result['code'], 'CONTROLLER_RESULT_UNKNOWN')
        self.assertIsNone(result['executed'])
        self.assertTrue(result['reconciliation_required'])
        self.assertFalse(result['reconciled'])
        self.assertIsNone(result['response'])
        self.assertEqual(len(server.received), 1)

    def test_truncated_reply_and_mismatched_identity_are_unknown_never_success(self):
        def wire(data, mutate=None):
            response = json.loads(make_controller_v2_response(
                data, status='COMPLETED', ok=True, executed=True))
            if mutate is not None:
                mutate(response)
            return (json.dumps(response, sort_keys=True) + '\n').encode()

        with LocalFakeControllerServer(
                lambda data: wire(data)[:-1], directory=str(self.root)) as server:
            result = cc.ControllerClient(server.path, timeout=1).execute_job(
                self.plan_id, 'FIND-001', run_id='20261220-171701')
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertIsNone(result['executed'])
        self.assertTrue(result['reconciliation_required'])
        self.assertFalse(result['reconciled'])
        mismatches = [
            lambda response: response.update(operation='cancel'),
            lambda response: response.update(run_id='20261220-171799'),
            lambda response: response.update(plan_id='b' * 64),
            lambda response: response.update(finding_ids=['FIND-OTHER']),
            lambda response: response.update(request_id='req-' + 'f' * 32),
            lambda response: response.pop('request_id'),
            lambda response: response.pop('operation'),
            lambda response: response.pop('plan_id'),
            lambda response: response.pop('run_id'),
            lambda response: response.pop('finding_ids'),
        ]
        for index, mutate in enumerate(mismatches):
            with self.subTest(index=index):
                with LocalFakeControllerServer(
                        lambda data, mutate=mutate: wire(data, mutate),
                        directory=str(self.root)) as server:
                    result = cc.ControllerClient(
                        server.path, timeout=1).execute_job(
                            self.plan_id, 'FIND-001',
                            run_id='20261220-171701')
                self.assertEqual(result['status'], 'UNKNOWN')
                self.assertIn(result['code'], (
                    'CONTROLLER_RESPONSE_MISMATCH',
                    'CONTROLLER_PROTOCOL_ERROR'))
                self.assertIsNone(result['executed'])
                self.assertTrue(result['reconciliation_required'])
                self.assertNotIn('COMPLETED', json.dumps(result))
                self.assertEqual(len(server.received), 1)

    def test_cli_without_endpoint_emits_structured_unavailable_json_and_does_not_execute(self):
        out = io.StringIO()
        with mock.patch.object(cc.socket, 'socket',
                               side_effect=AssertionError('socket must not be touched')):
            with contextlib.redirect_stdout(out):
                code = cc.main(['execute', '--plan-id', self.plan_id, '--intent', 'test'])
        self.assertEqual(code, 3)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload['status'], 'UNAVAILABLE')
        self.assertEqual(payload['code'], 'CONTROLLER_UNAVAILABLE')
        self.assertFalse(payload['executed'])
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['operation'], 'execute')
        # Unapproved endpoint on CLI is a structured failure too, never fallback.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cc.main(['status', '--endpoint', 'tcp://127.0.0.1:2375'])
        self.assertNotEqual(code, 0)
        payload = json.loads(out.getvalue().strip())
        self.assertFalse(payload['ok'])
        self.assertFalse(payload['executed'])
        self.assertIn(payload['code'], ('INVALID_ENDPOINT', 'UNSUPPORTED_ENDPOINT'))

if __name__ == '__main__':
    unittest.main()

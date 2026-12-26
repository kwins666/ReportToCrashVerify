#!/usr/bin/env python3
"""Run one prepared libFuzzer driver in isolated Docker or explicitly on the host.

This is the explicit host-side fuzz-driver execution helper for the
report-to-crash-verify Skill.  The CLI itself remains offline and never runs a
target.  The orchestrator must provide a trusted, prepared driver binary and
corpus; report prose is never interpreted as a command, argument, path or
trigger.  Execution requires ``--authorized`` and an ALLOW from the unchanged
``policy.execution_gate`` with explicit host authorization.

Docker is the default backend.  ``--backend local`` is an explicit opt-in for
trusted hosts without Docker: it performs no container, network or filesystem
isolation, and records that fact in ``run.json`` as a limitation.  It never
falls back from Docker to local execution.

The helper records the raw combined log, initial corpus, expanded corpus,
crash artifacts, driver hash, coverage counters, exit status and gate decision
in a caller-chosen output directory.  It does not symbolise crashes, decide a
finding verdict or write RTC archives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import policy

BACKEND_DOCKER = 'docker'
BACKEND_LOCAL = 'local'
BACKENDS = (BACKEND_DOCKER, BACKEND_LOCAL)
DEFAULT_IMAGE = 'rtc-fuzz-toolchain:bookworm'
EXECUTION_TIMEOUT_GRACE = 180
LOCAL_CPU_LIMIT_GRACE = 30
DEFAULT_ASAN_OPTIONS = (
    'detect_leaks=0:abort_on_error=0:symbolize=0:fast_unwind_on_fatal=1')
DEFAULT_UBSAN_OPTIONS = 'halt_on_error=0:print_stacktrace=0'
ASAN_ERROR_RE = re.compile(r'ERROR: AddressSanitizer: ([^\s]+)')
UBSAN_ERROR_RE = re.compile(r'runtime error:')
COVERAGE_RE = re.compile(
    r'#\d+\s+(?:INITED|DONE)\s+cov:\s+(\d+)\s+ft:\s+(\d+)\s+corp:\s+([^\s]+)')
EXECUTED_RE = re.compile(r'stat::number_of_executed_units:\s+(\d+)')
NEW_UNITS_RE = re.compile(r'stat::new_units_added:\s+(\d+)')


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_name(name):
    return bool(name) and name not in ('.', '..') and '/' not in name \
        and '\\' not in name and '\x00' not in name


def _prepare_output(output, corpus):
    output = Path(output).resolve()
    if output.exists():
        raise ValueError('output directory already exists')
    output.mkdir(parents=True)
    for name in ('input-corpus', 'artifacts', 'expanded-corpus'):
        (output / name).mkdir(mode=0o777)
        os.chmod(output / name, 0o777)
    if corpus is not None:
        source = Path(corpus).resolve()
        if not source.is_dir():
            raise ValueError('corpus must be an existing directory')
        for entry in sorted(source.iterdir()):
            if not entry.is_file():
                raise ValueError('corpus entries must be regular files')
            if not _safe_name(entry.name):
                raise ValueError('unsafe corpus file name')
            shutil.copyfile(entry, output / 'input-corpus' / entry.name)
            os.chmod(output / 'input-corpus' / entry.name, 0o644)
    os.chmod(output, 0o755)
    return output


def _fuzzer_args(*, max_total_time, max_len, timeout, rss_limit_mb, runs,
                 extra_args=(), corpus='/tmp/corpus',
                 artifact_prefix='/work/artifacts/'):
    args = [
        corpus,
        f'-max_total_time={max_total_time}',
        f'-max_len={max_len}',
        f'-timeout={timeout}',
        f'-rss_limit_mb={rss_limit_mb}',
        '-print_final_stats=1',
        f'-artifact_prefix={artifact_prefix}',
    ]
    if runs is not None:
        args.append(f'-runs={runs}')
    args.extend(extra_args)
    return args


def _execution_timeout(max_total_time):
    return max_total_time + EXECUTION_TIMEOUT_GRACE


def build_docker_command(*, image, driver, work_dir, fuzzer_args, cpus,
                         memory_mb, pids_limit, container_name):
    """Build the fixed, isolated Docker invocation (no shell command from input)."""
    wrapper = (
        'set -eu\n'
        'cp -a /work/input-corpus /tmp/corpus\n'
        'set +e\n'
        '/binaries/fuzz-target "$@"\n'
        'rc=$?\n'
        'set -e\n'
        'if [ -d /tmp/corpus ]; then\n'
        '  cp -a /tmp/corpus/. /work/expanded-corpus/ || true\n'
        'fi\n'
        'exit "$rc"\n'
    )
    return [
        'docker', 'run', '--rm', '--network', 'none',
        '--cpus', str(cpus), '--memory', f'{memory_mb}m',
        '--pids-limit', str(pids_limit), '--read-only',
        '--tmpfs', '/tmp:rw,size=128m,mode=1777',
        '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--user=65534:65534', '--name', container_name,
        '-v', f'{driver}:/binaries/fuzz-target:ro',
        '-v', f'{work_dir}:/work',
        '-e', f'ASAN_OPTIONS={DEFAULT_ASAN_OPTIONS}',
        '-e', f'UBSAN_OPTIONS={DEFAULT_UBSAN_OPTIONS}',
        image, 'sh', '-c', wrapper, 'sh', *fuzzer_args,
    ]


def build_local_command(*, driver, fuzzer_args):
    """Build the argv for the explicit host-local backend (never a shell)."""
    return [str(driver), *fuzzer_args]


def _local_cpu_limit_seconds(max_total_time):
    """Return the RLIMIT_CPU ceiling for one local libFuzzer process tree."""
    return max(1, int(math.ceil(max_total_time))) + LOCAL_CPU_LIMIT_GRACE


def _local_preexec(cpu_limit_seconds):
    """Apply best-effort POSIX limits to the local fuzzer child process."""
    def apply_limits():
        try:
            import resource
        except ImportError:
            return
        limits = ((resource.RLIMIT_CPU, cpu_limit_seconds),
                  (resource.RLIMIT_CORE, 0))
        for name, value in limits:
            try:
                soft, hard = resource.getrlimit(name)
                if hard != resource.RLIM_INFINITY:
                    value = min(value, hard)
                resource.setrlimit(name, (value, value))
            except (OSError, ValueError):
                continue
    return apply_limits


def _local_environment(temp_root):
    """Return a small environment for the local child; do not inherit secrets."""
    home = temp_root / 'home'
    tmp = temp_root / 'tmp'
    home.mkdir()
    tmp.mkdir()
    return {
        'PATH': os.environ.get('PATH', os.defpath),
        'HOME': str(home),
        'TMPDIR': str(tmp),
        'ASAN_OPTIONS': DEFAULT_ASAN_OPTIONS,
        'UBSAN_OPTIONS': DEFAULT_UBSAN_OPTIONS,
        'LC_ALL': 'C',
    }


def _kill_local_process_group(process):
    """Terminate the local fuzzer and any descendants in its session."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def _run_local_command(*, driver, fuzzer_args, cwd, env, wall_timeout,
                       cpu_limit_seconds):
    """Run one prepared driver locally and capture its combined output."""
    try:
        process = subprocess.Popen(
            build_local_command(driver=driver, fuzzer_args=fuzzer_args),
            cwd=str(cwd), env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
            preexec_fn=_local_preexec(cpu_limit_seconds))
    except (OSError, subprocess.SubprocessError) as exc:
        return b'', None, False, {
            'code': 'EXECUTION_FAILED', 'message': str(exc)}
    timed_out = False
    try:
        log_bytes, _ = process.communicate(timeout=wall_timeout)
        exit_code = process.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        exit_code = None
        _kill_local_process_group(process)
        try:
            log_bytes, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired as exc:
            log_bytes = exc.stdout or b''
    return log_bytes or b'', exit_code, timed_out, None


def _capture_local_expanded_corpus(source, destination):
    """Copy files produced in the temporary local corpus into the output."""
    for entry in sorted(source.iterdir()):
        if entry.is_file() and not entry.is_symlink() \
                and _safe_name(entry.name):
            shutil.copy2(entry, destination / entry.name)


def parse_fuzz_log(text):
    """Extract only bounded, non-authoritative observations from a raw log."""
    result = {
        'asan_error_type': None,
        'ubsan_errors': len(UBSAN_ERROR_RE.findall(text)),
        'coverage': None,
        'executed_units': None,
        'new_units_added': None,
    }
    match = ASAN_ERROR_RE.search(text)
    if match:
        result['asan_error_type'] = match.group(1).rstrip(':')
    matches = COVERAGE_RE.findall(text)
    if matches:
        cov, ft, corp = matches[-1]
        result['coverage'] = {'cov': int(cov), 'ft': int(ft), 'corp': corp}
    match = EXECUTED_RE.search(text)
    if match:
        result['executed_units'] = int(match.group(1))
    match = NEW_UNITS_RE.search(text)
    if match:
        result['new_units_added'] = int(match.group(1))
    return result


def _parser():
    parser = argparse.ArgumentParser(
        description='Run one prepared libFuzzer driver in isolated Docker '
                    'or explicitly on the local host.')
    parser.add_argument('--authorized', action='store_true',
                        help='explicit host authorization for this fuzz run')
    parser.add_argument('--backend', choices=BACKENDS,
                        default=BACKEND_DOCKER,
                        help='execution backend (default: isolated Docker)')
    parser.add_argument('--image', default=None,
                        help='Docker image for the docker backend '
                             f'(default: {DEFAULT_IMAGE})')
    parser.add_argument('--driver', required=True,
                        help='trusted prepared libFuzzer executable')
    parser.add_argument('--corpus', default=None,
                        help='optional directory of initial benign seed files')
    parser.add_argument('--output', required=True,
                        help='new directory for logs, run.json and artifacts')
    parser.add_argument('--max-total-time', type=int, default=30)
    parser.add_argument('--max-len', type=int, default=4096)
    parser.add_argument('--timeout', type=int, default=10)
    parser.add_argument('--rss-limit-mb', type=int, default=2048)
    parser.add_argument('--runs', type=int, default=None,
                        help='optional libFuzzer -runs cap (for seed replay)')
    parser.add_argument('--cpus', type=float, default=1.0)
    parser.add_argument('--memory-mb', type=int, default=1024)
    parser.add_argument('--pids-limit', type=int, default=128)
    parser.add_argument('--extra-arg', action='append', default=[],
                        help='extra libFuzzer argument; never from report text')
    return parser


def run(args):
    backend = getattr(args, 'backend', BACKEND_DOCKER)
    if backend not in BACKENDS:
        return {'success': False,
                'errors': [{'code': 'BAD_ARGUMENTS',
                            'message': 'unsupported backend'}]}
    if not args.authorized:
        return {'success': False,
                'errors': [{'code': 'NEED_AUTHORIZATION',
                            'message': 'explicit --authorized is required'}]}
    docker_backend = backend == BACKEND_DOCKER
    gate = policy.execution_gate({
        'mode': policy.MODE_AUTO,
        'environment': policy.ENVIRONMENT_HOST,
        'authorized': True,
        'isolation_verified': docker_backend,
        'test_available': True,
        'service_required': False,
        'service_available': None,
    })
    if gate['decision'] != policy.ALLOW:
        return {'success': False, 'data': {'gate': gate},
                'errors': [{'code': gate['decision'], 'message': gate['reason']}]}

    driver = Path(args.driver).resolve()
    if not driver.is_file():
        return {'success': False,
                'errors': [{'code': 'BAD_ARGUMENTS',
                            'message': 'driver must be an existing file'}]}
    image_arg = getattr(args, 'image', None)
    if docker_backend:
        image = image_arg or DEFAULT_IMAGE
    else:
        image = None
        if image_arg is not None:
            return {'success': False,
                    'errors': [{'code': 'BAD_ARGUMENTS',
                                'message': '--image is only valid with '
                                           '--backend docker'}]}
        if not os.access(driver, os.X_OK):
            return {'success': False,
                    'errors': [{'code': 'BAD_ARGUMENTS',
                                'message': 'driver must be executable for '
                                           '--backend local'}]}
    if args.max_total_time < 1 or args.max_len < 1 or args.timeout < 1 \
            or args.rss_limit_mb < 1 or args.memory_mb < 1 \
            or args.pids_limit < 1 or args.cpus <= 0:
        return {'success': False,
                'errors': [{'code': 'BAD_ARGUMENTS',
                            'message': 'resource limits must be positive'}]}
    if args.runs is not None and args.runs < 1:
        return {'success': False,
                'errors': [{'code': 'BAD_ARGUMENTS',
                            'message': '--runs must be positive'}]}
    try:
        work_dir = _prepare_output(args.output, args.corpus)
    except (OSError, ValueError) as exc:
        return {'success': False,
                'errors': [{'code': 'BAD_ARGUMENTS', 'message': str(exc)}]}

    wall_timeout = _execution_timeout(args.max_total_time)
    local_cpu_limit_seconds = _local_cpu_limit_seconds(args.max_total_time)
    started = time.monotonic()
    if docker_backend:
        fuzzer_args = _fuzzer_args(
            max_total_time=args.max_total_time, max_len=args.max_len,
            timeout=args.timeout, rss_limit_mb=args.rss_limit_mb,
            runs=args.runs, extra_args=args.extra_arg)
        container_name = f'rtc-fuzz-{uuid.uuid4().hex[:12]}'
        command = build_docker_command(
            image=image, driver=driver, work_dir=work_dir,
            fuzzer_args=fuzzer_args, cpus=args.cpus,
            memory_mb=args.memory_mb, pids_limit=args.pids_limit,
            container_name=container_name)
        timed_out = False
        error = None
        try:
            completed = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=wall_timeout)
            log_bytes = completed.stdout or b''
            exit_code = completed.returncode
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            log_bytes = exc.stdout or b''
            exit_code = None
            try:
                subprocess.run(
                    ['docker', 'rm', '-f', container_name],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                pass
        except OSError as exc:
            log_bytes = b''
            exit_code = None
            timed_out = False
            error = {'code': 'EXECUTION_FAILED', 'message': str(exc)}
    else:
        with tempfile.TemporaryDirectory(prefix='rtc-fuzz-local-') as temp_dir:
            temp_root = Path(temp_dir)
            temp_corpus = temp_root / 'corpus'
            shutil.copytree(work_dir / 'input-corpus', temp_corpus)
            environment = _local_environment(temp_root)
            fuzzer_args = _fuzzer_args(
                max_total_time=args.max_total_time, max_len=args.max_len,
                timeout=args.timeout, rss_limit_mb=args.rss_limit_mb,
                runs=args.runs, extra_args=args.extra_arg,
                corpus=str(temp_corpus),
                artifact_prefix=str(work_dir / 'artifacts') + '/')
            log_bytes, exit_code, timed_out, error = _run_local_command(
                driver=driver, fuzzer_args=fuzzer_args, cwd=temp_root,
                env=environment, wall_timeout=wall_timeout,
                cpu_limit_seconds=local_cpu_limit_seconds)
            _capture_local_expanded_corpus(
                temp_corpus, work_dir / 'expanded-corpus')
    duration_ms = int((time.monotonic() - started) * 1000)
    (work_dir / 'log.txt').write_bytes(log_bytes)
    text = log_bytes.decode('utf-8', errors='replace')
    parsed = parse_fuzz_log(text)
    artifacts = sorted(p.name for p in (work_dir / 'artifacts').iterdir()
                       if p.is_file())
    initial = [
        {'name': p.name, 'bytes': p.stat().st_size, 'sha256': _sha256(p)}
        for p in sorted((work_dir / 'input-corpus').iterdir()) if p.is_file()
    ]
    if docker_backend:
        isolation = {
            'kind': 'docker_container',
            'verified': True,
            'container_isolated': True,
            'network': 'none',
            'filesystem': 'read_only_root_with_tmpfs',
            'capabilities': 'dropped_all',
            'user': '65534:65534',
        }
        container_options = {
            'network': 'none', 'cpus': args.cpus,
            'memory_mb': args.memory_mb, 'pids_limit': args.pids_limit,
            'read_only': True, 'user': '65534:65534',
            'cap_drop': ['ALL'],
            'security_opt': ['no-new-privileges'],
        }
        local_options = None
        limitations = []
    else:
        isolation = {
            'kind': 'host_local',
            'verified': False,
            'container_isolated': False,
            'network': 'host_unrestricted',
            'filesystem': 'host_unrestricted',
            'capabilities': 'invoking_user',
            'user': 'invoking_user',
        }
        container_options = None
        local_options = {
            'network_isolated': False,
            'filesystem_isolated': False,
            'rss_limit_mb': args.rss_limit_mb,
            'cpu_limit_seconds': local_cpu_limit_seconds,
            'cpu_limit_enforcement': 'RLIMIT_CPU where available',
            'rlimit_core_bytes': 0,
            'wall_timeout_seconds': wall_timeout,
            'max_total_time_seconds': args.max_total_time,
            'max_len': args.max_len,
            'per_unit_timeout_seconds': args.timeout,
            'requested_cpus': args.cpus,
            'requested_memory_mb': args.memory_mb,
            'requested_pids_limit': args.pids_limit,
            'cpus_enforced': False,
            'memory_mb_enforced': False,
            'pids_limit_enforced': False,
            'environment_keys': [
                'PATH', 'HOME', 'TMPDIR', 'ASAN_OPTIONS',
                'UBSAN_OPTIONS', 'LC_ALL'],
        }
        limitations = [
            'Local host backend: no container, namespace, network or '
            'filesystem isolation; the driver runs as the invoking user '
            'and can access host resources.',
            'Local host backend: --cpus, --memory-mb and --pids-limit are '
            'not enforced; CPU is capped by RLIMIT_CPU where available, '
            'RSS by libFuzzer -rss_limit_mb, input by -max_len, and wall '
            'time by the wrapper timeout.',
            'Do not describe local-backend evidence as Docker-isolated or '
            'verified isolation; record this limitation in dynamic evidence.',
        ]
    summary = {
        'schema_version': 1,
        'tool': 'libFuzzer',
        'backend': backend,
        'driver': str(driver),
        'driver_sha256': _sha256(driver),
        'image': image,
        'authorized': True,
        'gate': gate,
        'isolation': isolation,
        'container_options': container_options,
        'local_options': local_options,
        'limitations': limitations,
        'asan_options': DEFAULT_ASAN_OPTIONS,
        'ubsan_options': DEFAULT_UBSAN_OPTIONS,
        'fuzzer_args': fuzzer_args,
        'initial_corpus': initial,
        'exit_code': exit_code,
        'timed_out': timed_out,
        'duration_ms': duration_ms,
        'log_ref': 'log.txt',
        'observations': parsed,
        'crash_artifacts': artifacts,
        'expanded_corpus_dir': 'expanded-corpus' if (work_dir / 'expanded-corpus').is_dir() else None,
    }
    (work_dir / 'run.json').write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if error is not None:
        return {'success': False, 'data': summary, 'errors': [error]}
    return {'success': True, 'data': summary, 'errors': []}


def main(argv=None):
    args = _parser().parse_args(argv)
    reply = run(args)
    print(json.dumps(reply, ensure_ascii=False, sort_keys=True))
    return 0 if reply['success'] else 2


if __name__ == '__main__':
    sys.exit(main())

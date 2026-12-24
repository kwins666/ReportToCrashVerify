"""Exercise a trusted, freshly built archive in a native, offline Rocky 8 container."""
import argparse
import json
from pathlib import Path
import subprocess

if __package__:
    from .check_portable_archive import check_archive
else:
    from check_portable_archive import check_archive

IMAGE = 'rockylinux:8@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732'
ARCH = {'linux-arm64': 'aarch64', 'linux-x64': 'x86_64'}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def docker(*args, stdin=None):
    return subprocess.run(['docker', *args], stdin=stdin, stdout=subprocess.PIPE,
                          check=True, timeout=180, text=True).stdout.strip()


def exercise(cid, archive, target, version):
    def shell(command):
        return docker('exec', cid, '/bin/sh', '-ec', command)

    arch = shell('uname -m')
    libc = shell('getconf GNU_LIBC_VERSION')
    require(arch == ARCH[target] and libc == 'glibc 2.28', 'wrong machine or glibc')
    shell('for p in python python3 pip pip3 uv; do if command -v "$p"; then exit 1; fi; done')
    with archive.open('rb') as stream:
        docker('exec', '-i', cid, 'tar', '-xzf', '-', '-C', '/work', stdin=stream)
    shell('mkdir /work/cwd /work/project /work/out /work/blocked "/work/移动 后"; chmod 555 /work/cwd /work/blocked')
    root = '/work/report-to-crash-verify'
    codes = []

    def call(*args, rc=0, error=None):
        process = subprocess.run(['docker', 'exec', '-w', '/work/cwd', '-e', 'HOME=/work/cwd',
                                  '-e', 'PATH=/nonexistent', '-e', 'PYTHONHOME=/invalid',
                                  '-e', 'PYTHONPATH=/invalid', cid, root + '/bin/rtc', *args],
                                 capture_output=True, timeout=90)
        require(process.returncode == rc and not process.stderr, f'{args[0]}: {process.returncode}, {process.stderr[:300]}')
        result = json.loads(process.stdout)
        require(result['success'] is (rc == 0), args[0])
        if error:
            require(result['errors'][0]['code'] == error, error)
        codes.append([args[0], rc])
        return result

    def snapshot(path):
        return shell(f'cd "{path}"; set -o pipefail; test -n "$(ls -A)"; '
                     'LC_ALL=C tar --sort=name --mtime=@0 -cf - . | sha256sum').split()[0]

    def review(output, run_id=None):
        base = ['--project', '/work/project', '--output', output]
        if run_id is None:
            init = call('init', *base)
            run_id = init['run_id']
            require(run_id and init['data']['versions']['rtc'] == version, 'wrong run version')
        base.extend(['--run', run_id])
        require(call('status', *base)['run_id'] == run_id, 'wrong run')
        report = call('report', *base, '--locale', 'zh-CN')['data']
        html = docker('exec', cid, 'cat', f"{output}/runs/{run_id}/{report['localized_artifacts'][0]}")
        require('证据裁决库 v' + version in html, 'missing Chinese version heading')
        require(call('report', *base, '--locale', 'zh-CN')['data']['changed'] is False, 'report drift')
        validation = call('validate', *base)['data']
        require(validation['valid'] and len(validation['checks']) == 27, 'validation failed')
        return run_id

    call('--invalid-portable-probe', rc=2, error='BAD_ARGUMENTS')
    rid = review('/work/out')
    before = snapshot('/work/out')
    moved = '/work/移动 后/report-to-crash-verify'
    shell(f'test -d "{root}" && test ! -e "{moved}"; mv "{root}" "{moved}"; chmod -R a-w "{moved}"')
    root = moved
    program = snapshot(root)
    review('/work/out', rid)
    require(before == snapshot('/work/out'), 'relocation changed run data')
    review('/work/fresh')
    call('init', '--project', '/work/project', '--output', '/work/blocked', rc=4, error='IO_ERROR')
    require(program == snapshot(root), 'package changed')
    shell('test -z "$(ls -A /work/blocked)"; test -z "$(ls -A /work/cwd)"')
    return dict(machine=arch, libc=libc, kernel=shell('uname -r'), calls=codes,
                program_tree_sha256=program, output_tree_sha256=before)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('target', choices=ARCH)
    parser.add_argument('version')
    parser.add_argument('commit')
    args = parser.parse_args()
    report = check_archive(args.archive, expected_target=args.target, expected_version=args.version)
    require(report['success'] and report['source_clean'] and report['source_commit'] == args.commit, 'unverified build')
    machine = docker('info', '--format', '{{.Architecture}}')
    require(machine in (ARCH[args.target], {'linux-x64': 'amd64', 'linux-arm64': 'arm64'}[args.target]),
            'native Docker engine required')
    cid = docker('run', '-d', '--network', 'none', '--read-only', '--user', '501:20',
                 '--cap-drop=ALL', '--security-opt=no-new-privileges', '--tmpfs', '/work:rw,exec,nosuid,mode=1777,size=1g',
                 '--tmpfs', '/tmp:rw,noexec,nosuid,mode=1777,size=256m', IMAGE, 'sleep', '900')
    try:
        result = exercise(cid, args.archive, args.target, args.version)
        print(json.dumps(dict(result, image=IMAGE, archive_sha256=report['archive_sha256'], success=True)))
    finally:
        docker('rm', '-f', cid)


if __name__ == '__main__':
    main()

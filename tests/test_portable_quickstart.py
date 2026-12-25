"""Execute published Bash blocks with fake verification commands in temporary homes."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STUBS = '''
uname() { echo "$MACHINE"; }
gh() { echo "gh $*"; [[ "$*" != *"$FAIL"* ]]; }
sha256sum() { echo CHECKSUM; [[ $FAIL != checksum ]]; }
tar() {
    echo "EXTRACT $2"
    local tree="$4/report-to-crash-verify"
    mkdir -p "$tree/bin"
    touch "$tree/bin/rtc" "$tree/SKILL.md"
    chmod +x "$tree/bin/rtc"
}
'''


class QuickStartTests(unittest.TestCase):
    def test_install_blocks(self):
        for name in ('README.md', 'README.zh-CN.md'):
            blocks = re.findall(r'```bash\n(.*?)```', (ROOT / name).read_text(), re.S)
            script, = [b for b in blocks if 'tar -xzf' in b]
            for case in ('release verify ', 'attestation verify', 'verify-asset', 'checksum',
                         'directory', 'link', 'x86_64', 'aarch64', 'unsupported', 'placeholder'):
                with self.subTest(name=name, case=case), tempfile.TemporaryDirectory() as tmp:
                    dest = Path(tmp) / '.dsh/skills/report-to-crash-verify'
                    if case == 'directory':
                        dest.mkdir(parents=True)
                    if case == 'link':
                        dest.parent.mkdir(parents=True)
                        dest.symlink_to(Path(tmp) / 'missing')
                    machine = case if case in ('x86_64', 'aarch64', 'unsupported') else 'x86_64'
                    code = script if case == 'placeholder' else re.sub('RELEASE_COMMIT=.*', 'RELEASE_COMMIT=' + 'a'*40, script)
                    # BSD mv lacks GNU -T; Linux CI runs the real GNU command.
                    compat = 'mv() { [[ $1 == -Tn ]] && command mv -n "$2" "$3"; }\n' if sys.platform == 'darwin' else ''
                    result = subprocess.run(['bash', '--noprofile', '--norc', '-c', STUBS + compat + code],
                                            cwd=tmp, capture_output=True, text=True, timeout=10,
                                            env=dict(HOME=tmp, MACHINE=machine, FAIL=case, PATH='/usr/bin:/bin'))
                    log = result.stdout
                    if case not in ('x86_64', 'aarch64'):
                        self.assertNotIn('EXTRACT', log)
                        self.assertNotEqual(result.returncode, 0)
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((dest / 'bin/rtc').is_file())
                    arch = 'x64' if case == 'x86_64' else 'arm64'
                    self.assertIn(f'EXTRACT rtc-0.5.0-rc.1-linux-{arch}.tar.gz', log)
                    before, _, after = log.partition('CHECKSUM')
                    self.assertIn('EXTRACT', after)
                    self.assertIn('gh release verify ', before)
                    for asset in ('SHA256SUMS', 'rtc-0.5.0-rc.1-linux-arm64.tar.gz', 'rtc-0.5.0-rc.1-linux-x64.tar.gz'):
                        self.assertIn('gh attestation verify ' + asset, before)
                        self.assertIn('gh release verify-asset v0.5.0-rc.1 ' + asset, before)

    def test_usage_links_to_verified_install_not_standalone_extraction(self):
        for suffix in ('', '.zh-CN'):
            text = (ROOT / f'docs/usage{suffix}.md').read_text()
            self.assertNotIn('tar -xzf', text)
            self.assertIn(f'../README{suffix}.md#', text)

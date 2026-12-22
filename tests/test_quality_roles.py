"""Role briefs keep engineering and observation inputs separate."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1] / 'skills/report-to-crash-verify'


class DriverRoleContractTests(unittest.TestCase):
    def test_reviewer_has_two_phases_and_no_execution(self):
        brief = (ROOT / 'agents/driver-reviewer.md').read_text('utf-8')
        for phrase in ('Phase 1', 'Phase 2', 'Q01', 'Q07',
                       'not proven by a self-declared boolean',
                       'Never generate a targeted trigger',
                       'do not write the workspace'):
            self.assertIn(phrase, brief)

    def test_existing_roles_refer_to_frozen_quality_inputs(self):
        test = (ROOT / 'agents/test-reviewer.md').read_text('utf-8')
        judge = (ROOT / 'agents/judge.md').read_text('utf-8')
        skill = (ROOT / 'SKILL.md').read_text('utf-8')
        self.assertIn('frozen `driver-reviewer` opinion', test)
        self.assertIn('Never reopen Q01', test)
        self.assertIn('do not rescore items', judge)
        self.assertIn('agents/driver-reviewer.md', skill)

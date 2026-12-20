"""Offline Task 8 recovery tests: no Docker or target execution."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import execution_journal as journal


class RecoveryJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name) / '20261220-130000'
        (self.run / 'execution' / 'jobs').mkdir(parents=True)
        os.chmod(self.run / 'execution', 0o700)
        os.chmod(self.run / 'execution' / 'jobs', 0o700)
        self.job = 'job-' + 'a' * 32

    def test_journal_is_private_and_roundtrips(self):
        doc = journal.write_journal(self.run, self.job, state='BUILDING',
                                    plan_id='a' * 64, lease_id='L1', phase='build',
                                    containers=['container-1'])
        self.assertEqual(doc['state'], 'BUILDING')
        self.assertFalse(doc['resume_allowed'])
        self.assertEqual(journal.read_journal(self.run, self.job), doc)
        self.assertEqual(os.stat(journal.journal_path(self.run, self.job)).st_mode & 0o777, 0o600)

    def test_invalid_states_and_ids_rejected(self):
        for state in ('COMPLETED', 'RUNNING; rm -rf /', '', None):
            with self.assertRaises(journal.ExecutionRecoveryError):
                journal.write_journal(self.run, self.job, state=state)
        with self.assertRaises(journal.ExecutionRecoveryError):
            journal.journal_path(self.run, 'job-' + 'a' * 31)

    def test_pending_recovery_reports_unknown_jobs_without_rerun(self):
        journal.write_journal(self.run, self.job, state='BUILDING', phase='build', containers=['c1'])
        report = journal.reconcile_after_restart(self.run)
        self.assertEqual(report['valid'], True)
        self.assertEqual(report['pending'][0]['job_id'], self.job)
        self.assertEqual(report['pending'][0]['action'], 'RECONCILE_OR_CANCEL')
        self.assertEqual(report['recovered'], [])
        self.assertEqual(report, journal.reconcile_after_restart(self.run))

    def test_tampered_journal_is_not_silently_recovered(self):
        journal.write_journal(self.run, self.job, state='TESTING', phase='test')
        path = journal.journal_path(self.run, self.job)
        data = json.loads(path.read_text())
        data['run_id'] = 'other-run'
        path.write_text(json.dumps(data))
        with self.assertRaises(journal.ExecutionRecoveryError):
            journal.read_journal(self.run, self.job)
        self.assertEqual(journal.reconcile_after_restart(self.run)['pending'], [])

    def test_journal_clears_only_existing_private_file(self):
        journal.write_journal(self.run, self.job, state='CANCEL_REQUESTED')
        journal.clear_journal(self.run, self.job)
        self.assertFalse(journal.journal_path(self.run, self.job).exists())
        journal.clear_journal(self.run, self.job)

    def test_insecure_dir_rejected_before_creating_journal(self):
        os.chmod(self.run / 'execution' / 'jobs', 0o755)
        with self.assertRaises(journal.ExecutionRecoveryError):
            journal.write_journal(self.run, self.job, state='BUILDING')


if __name__ == '__main__':
    unittest.main()

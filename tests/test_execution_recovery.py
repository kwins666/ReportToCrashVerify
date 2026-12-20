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
import execution_jobs as ej
import execution_budget as eb
from tools.controller import docker_backend as db
from tools.controller import executor as ex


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


class RestartDockerRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name) / 'run'; self.run.mkdir()
        (self.run / 'execution' / 'jobs').mkdir(parents=True)
        os.chmod(self.run / 'execution', 0o700); os.chmod(self.run / 'execution' / 'jobs', 0o700)
        self.job_id = 'job-' + 'a' * 32
        import source_snapshot as ss
        self.project = Path(self.tmp.name) / 'project'; self.project.mkdir()
        (self.project / 'fixture.txt').write_text('synthetic harmless snapshot')
        snap = ss.create_snapshot(self.project)
        self.snapshot_dir = self.run / 'execution' / 'snapshots' / snap['source_sha256'].split(':', 1)[1]
        ss.persist_snapshot(self.project, snap, self.snapshot_dir)
        self.plan = ex.ExecutionPlan.from_plan(dict(exjson_plan(source_sha256=snap['source_sha256'])))

    def test_restart_reclaims_stopped_owned_container_without_start_or_create(self):
        from tests.test_docker_contract import DockerSimulator, make_docker
        sim = DockerSimulator()
        runner = sim.runner()
        old = db.DockerExecutor(runner=runner, owner_token='owner-restart')
        a = old._build_create_argv(self.plan, effective_limits(), str(self.snapshot_dir), self.job_id, 'rtc-' + self.job_id[4:])
        from tests.test_docker_contract import ok
        sim.handle(tuple(a), 30, sim.runner())
        journal.write_journal(self.run, self.job_id, state='TESTING', phase='test')
        fresh = db.DockerExecutor(runner=runner, owner_token='owner-restart')
        out = journal.reconcile_with_executor(self.run, job_id=self.job_id, executor=fresh,
                                             plan=self.plan, limits=effective_limits())
        self.assertEqual(out['cleanup'], 'CLEAN'); self.assertFalse(journal.journal_path(self.run, self.job_id).exists())
        self.assertFalse(any(a[1] in ('create','start','wait') for a in runner.commands() if len(a)>1))

    def test_wrong_owner_left_pending_and_journal_retained(self):
        from tests.test_docker_contract import DockerSimulator
        sim = DockerSimulator(); runner = sim.runner(); old = db.DockerExecutor(runner=runner, owner_token='owner-real')
        a = old._build_create_argv(self.plan, effective_limits(), str(self.snapshot_dir), self.job_id, 'rtc-' + self.job_id[4:])
        from tests.test_docker_contract import ok
        sim.handle(tuple(a), 30, sim.runner())
        journal.write_journal(self.run, self.job_id, state='TESTING', phase='test')
        fresh = db.DockerExecutor(runner=runner, owner_token='owner-other')
        out = journal.reconcile_with_executor(self.run, job_id=self.job_id, executor=fresh,
                                             plan=self.plan, limits=effective_limits())
        self.assertEqual(out['cleanup'], 'CLEANUP_PENDING'); self.assertTrue(journal.journal_path(self.run, self.job_id).exists())
        self.assertEqual(sim.rm_targets, [])


def exjson_plan(*, source_sha256='sha256:'+'1'*64):
    return {'schema_version': 1, 'project_id': 'c'*64, 'run_id': 'run', 'source_sha256': source_sha256,
            'image_digest': 'sha256:'+'2'*64, 'platform': {'os':'linux','architecture':'amd64'},
            'recipe_id': 'ctest-approved-v1', 'test_ids': ['synthetic_example_test'], 'profiles': ['standard'],
            'limits': {'cpu_count': 4,'memory_bytes': 8*1024**3,'max_duration_seconds': 3600,'build_retries': 2,'test_retries': 2},
            'policy_version': 'rtc-execution-policy-v1'}


def effective_limits():
    from tools.controller import docker_backend
    admin = {'cpu_count':16,'memory_bytes':64*1024**3,'max_duration_seconds':14400,'build_retries':5,'test_retries':5,'max_processes':256,'temp_disk_bytes':20*1024**3,'log_bytes':100*1024**2,'artifact_bytes':500*1024**2,'step_timeout_seconds':600}
    host = {'verified':True,'cpu_count':8,'memory_bytes':32*1024**3,'max_processes':128,'temp_disk_bytes':100*1024**3}
    return eb.effective_limits('standard', admin_max=admin, host_capacity=host)


if __name__ == '__main__':
    unittest.main()

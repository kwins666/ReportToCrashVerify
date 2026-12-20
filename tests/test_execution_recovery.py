"""Offline Task 8 recovery tests: no Docker or target execution."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'skills' / 'report-to-crash-verify' / 'scripts'
for entry in (str(SCRIPTS), str(ROOT), str(ROOT / 'tests')):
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
        report = journal.reconcile_after_restart(self.run)
        self.assertEqual(report['pending'], [])
        self.assertFalse(report['valid'])
        self.assertEqual(report['errors'],
                         [{'code': 'RECOVERY_JOURNAL_INVALID',
                           'job_id': self.job}])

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

    def _make(self, owner='owner-restart'):
        from tests.test_docker_contract import DockerSimulator
        sim = DockerSimulator()
        runner = sim.runner()
        old = db.DockerExecutor(runner=runner, owner_token=owner)
        name = 'rtc-' + self.job_id[4:]
        argv = old._build_create_argv(self.plan, effective_limits(), str(self.snapshot_dir), self.job_id, name)
        sim.handle(tuple(argv), 30, sim.runner())
        return sim, runner

    def test_restart_reclaims_recorded_owned_container_without_start_or_create(self):
        sim, runner = self._make()
        container_id = next(iter(sim.containers))
        fresh = db.DockerExecutor(runner=runner, owner_token='owner-restart')
        name = 'rtc-' + self.job_id[4:]
        out = fresh.reconcile_recorded_container(
            job_id=self.job_id, plan=self.plan, owner_token='owner-restart',
            resource_id=container_id, container_name=name, attempt_id=self.job_id)
        self.assertEqual(out['cleanup'], 'CLEAN'); self.assertEqual(sim.containers, {})
        self.assertNotIn('create', runner.subcommands())
        self.assertNotIn('start', runner.subcommands())
        self.assertNotIn('wait', runner.subcommands())

    def test_wrong_owner_left_pending_and_not_removed(self):
        sim, runner = self._make('owner-real')
        container_id = next(iter(sim.containers))
        fresh = db.DockerExecutor(runner=runner, owner_token='owner-other')
        name = 'rtc-' + self.job_id[4:]
        out = fresh.reconcile_recorded_container(
            job_id=self.job_id, plan=self.plan, owner_token='owner-other',
            resource_id=container_id, container_name=name, attempt_id=self.job_id)
        self.assertEqual(out['cleanup'], 'CLEANUP_PENDING')
        self.assertIn(container_id, sim.containers)
        self.assertEqual(sim.rm_targets, [])

    def test_missing_pending_name_is_not_clean_and_never_removes(self):
        sim, runner = self._make('owner-restart')
        fresh = db.DockerExecutor(runner=runner, owner_token='owner-restart')
        name = 'rtc-' + self.job_id[4:]
        out = fresh.inspect_named_pending(
            job_id=self.job_id, plan=self.plan, owner_token='owner-restart',
            container_name=name, attempt_id='job-' + 'b' * 32)
        self.assertEqual(out['cleanup'], 'CLEANUP_PENDING')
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



class RealPathDockerRestartTests(unittest.TestCase):
    """Exercise submit -> recipe prepare with only an in-memory fake Docker CLI."""

    def setUp(self):
        from test_execution_jobs import ReviewRegressionTests
        from tools.controller import approval
        global ApprovalAuthority
        ApprovalAuthority = approval.ApprovalAuthority
        self.case = ReviewRegressionTests(
            'test_real_docker_executor_recipe_path_runs_isolated_configure_build_and_ctest')
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.run = self.case.run_harness()
        self.store = self.case.root / 'controller-state'
        self.authority = ApprovalAuthority(
            store_dir=self.store, workspace_root=self.run.workspace)
        self.run.authority = self.authority
        self.grant = self.run.issue()
        import test_execution_jobs as job_tests
        self.runner = job_tests.FakeDockerCliRunner()
        self.manager = self.run.jobs(
            build_executor=None, test_executor=None, runner=self.runner)

    def test_real_submit_interrupt_then_fresh_instance_reclaims_actual_container(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        creates = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                creates.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        self.assertEqual(len(creates), 1)
        self.assertIn(creates[0], self.runner.containers)
        # The process "dies" here: the manager/executor/authority instances and
        # report are discarded. A real crash releases every flock when the
        # process exits; closing the descriptors here models that without
        # unlinking or otherwise repairing the on-disk workspace.
        dying = self.manager
        del self.manager
        for record in dying._jobs.values():
            handle = getattr(record, 'workspace', None)
            if handle is not None and handle._lock_fd is not None:
                os.close(handle._lock_fd)
                handle._lock_fd = None
        fresh_authority = ApprovalAuthority(
            store_dir=self.store, workspace_root=self.run.workspace)
        fresh = self.run.jobs(
            authority=fresh_authority, build_executor=None,
            test_executor=None, runner=self.runner)
        journals = list((self.run.run_dir / 'execution' / 'jobs').glob('*.runtime.json'))
        self.assertEqual(len(journals), 1)
        job_id = journals[0].name[:-len('.runtime.json')]
        # No API may guess the container from a project job id.
        self.assertNotIn(creates[0], (self.run.run_dir / 'execution' / 'jobs' / (job_id + '.runtime.json')).read_text())
        before_creates = len(self.runner.create_commands)
        before_runs = sum(1 for argv, _timeout in self.runner.calls
                          if len(argv) > 1 and argv[1] in ('start', 'wait'))
        ledger_path = self.run.run_dir / 'execution' / 'ledger.json'
        ledger_before = ledger_path.read_bytes()
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertNotIn(creates[0], self.runner.containers)
        self.assertEqual(len(self.runner.create_commands), before_creates)
        after_runs = sum(1 for argv, _timeout in self.runner.calls
                         if len(argv) > 1 and argv[1] in ('start', 'wait'))
        self.assertEqual(after_runs, before_runs)
        self.assertEqual(ledger_path.read_bytes(), ledger_before)
        self.assertFalse(journals[0].exists())
        attempt = fresh._authority.get_attempt(job_id)
        self.assertEqual(attempt['state'], 'RECONCILED')
        self.assertTrue(attempt['reconciled'])
        workspaces_root = self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
        self.assertFalse((workspaces_root / job_id).exists())
        self.assertFalse((workspaces_root / (job_id + '.workspace.json')).exists())
        again = fresh.recover(job_id=job_id)
        self.assertEqual(again['cleanup'], 'CLEAN')
        self.assertEqual(len(self.runner.create_commands), before_creates)

    def test_crashed_manager_slot_blocks_new_instances_until_recovery(self):
        fresh, job_id, container_id = self._interrupt_and_release_locks()
        active = self.authority.get_project_slot(self.run.project_id)
        self.assertEqual(active['state'], 'ACTIVE')
        self.assertEqual(active['job_id'], job_id)
        self.assertEqual(active['run_id'], self.run.run_id)
        # A new manager for the crashed run cannot simply acquire a fresh
        # generation, and a different run of the same project is blocked too.
        same_run = self.run.submit(fresh)
        self.assertEqual(same_run.status, 'BLOCKED')
        self.assertEqual(same_run.code, 'PROJECT_SLOT_BUSY')
        other = self.case.run_harness(run_id='20261220-171705')
        other.authority = self.authority
        other.issue()
        blocked = other.submit(other.jobs())
        self.assertEqual(blocked.status, 'BLOCKED')
        self.assertEqual(blocked.code, 'PROJECT_SLOT_BUSY')
        self.assertEqual(other.build_fake.prepare_count, 0)
        self.assertEqual(other.build_fake.run_count, 0)
        # Only a successful recovery of the old job releases its exact slot.
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertNotIn(container_id, self.runner.containers)
        self.assertEqual(
            self.authority.get_project_slot(self.run.project_id)['state'],
            'RELEASED')
        allowed = other.submit(other.jobs())
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())

    def test_legacy_unresolved_attempt_without_slots_blocks_until_recovery(self):
        fresh, job_id, container_id = self._interrupt_and_release_locks()

        def strip_new_slot_state(state):
            state.pop('project_slots', None)
            for attempt in state.get('attempts', {}).values():
                if isinstance(attempt, dict):
                    for key in ('project_id', 'project_slot_token',
                                'project_slot_generation'):
                        attempt.pop(key, None)
            return None, state

        fresh._authority._backend.transact(strip_new_slot_state)
        self.assertIsNone(self.authority.get_project_slot(self.run.project_id))
        other = self.case.run_harness(run_id='20261220-171706')
        other.authority = self.authority
        other.issue()
        denied = other.submit(other.jobs())
        self.assertEqual(denied.status, 'BLOCKED')
        self.assertEqual(denied.code, 'PROJECT_SLOT_BUSY')
        self.assertEqual(other.build_fake.prepare_count, 0)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertNotIn(container_id, self.runner.containers)
        attempt = self.authority.get_attempt(job_id)
        self.assertEqual(attempt['state'], 'RECONCILED')
        self.assertIsNone(other.authority.get_project_slot(self.run.project_id))
        allowed = other.submit(other.jobs())
        self.assertEqual(allowed.status, 'COMPLETED', allowed.as_dict())
        self.assertEqual(
            other.authority.get_project_slot(self.run.project_id)['state'],
            'RELEASED')

    def test_normal_completion_keeps_a_reconciled_tombstone(self):
        job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        attempt = self.authority.get_attempt(job.job_id)
        self.assertEqual(attempt['state'], 'RECONCILED')
        self.assertTrue(attempt['reconciled'])
        self.assertEqual(attempt['cleanup'], 'CLEAN')
        self.assertEqual(attempt['remaining'], [])
        self.assertFalse(journal.journal_path(self.run.run_dir, job.job_id).exists())

    def test_tombstone_clears_leftover_journal_without_any_docker_call(self):
        job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        # Model a crash immediately after the durable tombstone was written
        # but before the runtime journal was unlinked.
        attempt = self.authority.get_attempt(job.job_id)
        journal.write_journal(
            self.run.run_dir, job.job_id, state='TESTING',
            plan_id=self.run.plan_id, lease_id=attempt['lease_id'],
            phase=attempt['phase'], attempt_id=attempt['attempt_id'],
            attempt_number=attempt['attempt_number'])
        before = len(self.runner.calls)
        result = self.manager.recover(job_id=job.job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertEqual(len(self.runner.calls), before)
        self.assertFalse(journal.journal_path(self.run.run_dir, job.job_id).exists())

    def test_missing_name_after_interrupted_create_is_not_clean(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        self.assertEqual(len(created), 1)
        # The trusted record has not yet received the container id.  If the
        # container is now absent, that absence cannot prove it will not be
        # materialised later by a create that was already in flight.
        del self.runner.containers[created[0]]
        for name, container_id in list(self.runner.by_name.items()):
            if container_id == created[0]:
                del self.runner.by_name[name]
        fresh = self.run.jobs(
            authority=ApprovalAuthority(store_dir=self.store,
                                        workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        journals = list((self.run.run_dir / 'execution' / 'jobs').glob('*.runtime.json'))
        self.assertEqual(len(journals), 1)
        job_id = journals[0].name[:-len('.runtime.json')]
        before = len(self.runner.create_commands)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(len(self.runner.create_commands), before)
        self.assertTrue(journals[0].exists())
        self.assertNotEqual(fresh._authority.get_attempt(job_id)['state'],
                            'RECONCILED')

    def test_retry_records_new_attempt_after_prior_cleanup_is_confirmed(self):
        original_handle = self.runner.handle
        failed_once = [False]
        def fail_first_start(argv):
            if argv[1] == 'start' and not failed_once[0]:
                failed_once[0] = True
                return db.CommandResult(
                    returncode=1, stdout='', stderr='synthetic start failure')
            return original_handle(argv)
        self.runner.handle = fail_first_start
        job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        self.assertGreater(len(self.runner.create_commands), 1)
        attempt = self.authority.get_attempt(job.job_id)
        self.assertEqual(attempt['state'], 'RECONCILED')
        self.assertEqual(attempt['cleanup'], 'CLEAN')

    def test_missing_durable_attempt_identity_never_clears_journal(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        journals = list((self.run.run_dir / 'execution' / 'jobs').glob('*.runtime.json'))
        self.assertEqual(len(journals), 1)
        job_id = journals[0].name[:-len('.runtime.json')]
        # Remove only the durable execution association; the journal might be
        # old/v1 or tampered. Recovery must keep the journal pending.
        from tools.controller.approval import InMemoryApprovalBackend
        fresh_authority = ApprovalAuthority(
            backend=InMemoryApprovalBackend())
        fresh = self.run.jobs(authority=fresh_authority,
                              build_executor=None, test_executor=None,
                              runner=self.runner)
        before = len(self.runner.create_commands)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertEqual(len(self.runner.create_commands), before)
        self.assertTrue(journals[0].exists())

    def test_retry_after_clean_create_failure_uses_new_attempt(self):
        original_handle = self.runner.handle
        create_calls = []
        def fail_first_create(argv):
            if argv[1] == 'create':
                create_calls.append(argv)
                if len(create_calls) == 1:
                    return db.CommandResult(
                        returncode=1, stdout='',
                        stderr='synthetic create failure')
            return original_handle(argv)
        self.runner.handle = fail_first_create
        job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        self.assertGreaterEqual(len(create_calls), 2)
        self.assertEqual(job.attempts['build'], 2)
        attempt = self.authority.get_attempt(job.job_id)
        self.assertEqual(attempt['state'], 'RECONCILED')

    def test_tombstone_failure_keeps_journal_until_reconcile_succeeds(self):
        with mock.patch.object(
                self.authority, 'reconcile_attempt',
                side_effect=RuntimeError('injected tombstone failure')):
            job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'COMPLETED', job.as_dict())
        journal_path = journal.journal_path(self.run.run_dir, job.job_id)
        self.assertTrue(journal_path.exists())
        self.assertNotEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')
        recovered = self.manager.recover(job_id=job.job_id)
        self.assertEqual(recovered['cleanup'], 'CLEAN', recovered)
        self.assertFalse(journal_path.exists())
        self.assertEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')
        workspaces = self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
        self.assertEqual(list(workspaces.iterdir()), [])

    def test_terminal_state_persist_failure_keeps_journal_and_blocks_tombstone(self):
        error = ej.JobsError(
            'JOBS_REGISTRY_UNAVAILABLE', 'injected terminal state failure')
        with mock.patch.object(
                self.manager, '_persist_record', side_effect=error):
            job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'BLOCKED', job.as_dict())
        self.assertEqual(job.code, 'JOBS_REGISTRY_UNAVAILABLE')
        path = journal.journal_path(self.run.run_dir, job.job_id)
        self.assertTrue(path.exists())
        self.assertNotEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')
        reconciled = self.manager.reconcile(job.job_id)
        self.assertEqual(reconciled.status, 'BLOCKED')
        self.assertFalse(path.exists())
        self.assertEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')

    def _interrupt_and_release_locks(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        for record in self.manager._jobs.values():
            handle = getattr(record, 'workspace', None)
            if handle is not None and handle._lock_fd is not None:
                os.close(handle._lock_fd)
                handle._lock_fd = None
        journals = list(
            (self.run.run_dir / 'execution' / 'jobs').glob('*.runtime.json'))
        self.assertEqual(len(journals), 1)
        job_id = journals[0].name[:-len('.runtime.json')]
        fresh = self.run.jobs(
            authority=ApprovalAuthority(
                store_dir=self.store, workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        return fresh, job_id, created[0]

    def test_recovery_finishes_after_crash_between_rmdir_and_marker_unlink(self):
        fresh, job_id, _container_id = self._interrupt_and_release_locks()
        workspaces = self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
        shutil.rmtree(workspaces / job_id)
        self.assertTrue((workspaces / (job_id + '.workspace.json')).exists())
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertFalse((workspaces / (job_id + '.workspace.json')).exists())
        self.assertFalse((workspaces / (job_id + '.lock')).exists())

    def test_recovery_finishes_after_crash_between_marker_and_lock_unlink(self):
        fresh, job_id, _container_id = self._interrupt_and_release_locks()
        workspaces = self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
        shutil.rmtree(workspaces / job_id)
        (workspaces / (job_id + '.workspace.json')).unlink()
        self.assertTrue((workspaces / (job_id + '.lock')).exists())
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEAN', result)
        self.assertFalse((workspaces / (job_id + '.lock')).exists())

    def test_live_old_controller_lock_blocks_recovery_before_any_docker_call(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        # The original manager still holds its workspace flock, as a live
        # process would. A second recovery instance must touch nothing.
        fresh = self.run.jobs(
            authority=ApprovalAuthority(
                store_dir=self.store, workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        journal_doc = next(
            (self.run.run_dir / 'execution' / 'jobs').glob('*.runtime.json'))
        before = len(self.runner.calls)
        result = fresh.recover(job_id=self.manager._jobs[next(
            iter(self.manager._jobs))].job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(result['code'], 'WORKSPACE_IN_USE')
        self.assertEqual(len(self.runner.calls), before)
        self.assertIn(created[0], self.runner.containers)
        self.assertTrue(journal_doc.exists())

    def test_moved_workspace_lock_is_never_replaced_by_recovery(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        job_id = next(iter(self.manager._jobs))
        lock_path = (self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
                     / (job_id + '.lock'))
        moved = lock_path.with_name(lock_path.name + '.moved')
        os.rename(lock_path, moved)
        fresh = self.run.jobs(
            authority=ApprovalAuthority(
                store_dir=self.store, workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        before = len(self.runner.calls)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(result['code'], 'WORKSPACE_UNAVAILABLE')
        self.assertEqual(len(self.runner.calls), before)
        self.assertIn(created[0], self.runner.containers)
        self.assertFalse(lock_path.exists())

    def test_replaced_workspace_lock_inode_is_rejected_before_docker(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        job_id = next(iter(self.manager._jobs))
        lock_path = (self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
                     / (job_id + '.lock'))
        moved = lock_path.with_name(lock_path.name + '.moved')
        os.rename(lock_path, moved)
        lock_path.write_bytes(b'')
        os.chmod(lock_path, 0o600)
        fresh = self.run.jobs(
            authority=ApprovalAuthority(
                store_dir=self.store, workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        before = len(self.runner.calls)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(result['code'], 'WORKSPACE_UNSAFE')
        self.assertEqual(len(self.runner.calls), before)
        self.assertIn(created[0], self.runner.containers)
        self.assertTrue(lock_path.exists())

    def test_recreated_empty_workspace_root_cannot_acquire_a_replacement_lock(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        created = []
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                created.append(result.stdout.strip())
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        workspaces = self.run.run_dir / 'execution' / 'jobs' / 'workspaces'
        moved = workspaces.with_name('workspaces-old')
        os.rename(workspaces, moved)
        workspaces.mkdir(mode=0o700)
        fresh = self.run.jobs(
            authority=ApprovalAuthority(
                store_dir=self.store, workspace_root=self.run.workspace),
            build_executor=None, test_executor=None, runner=self.runner)
        before = len(self.runner.calls)
        result = fresh.recover(job_id=next(iter(self.manager._jobs)))
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(result['code'], 'WORKSPACE_UNAVAILABLE')
        self.assertEqual(len(self.runner.calls), before)
        self.assertEqual(list(workspaces.iterdir()), [])
        self.assertIn(created[0], self.runner.containers)

    def _assert_journal_mismatch(self, field, value,
                                 expected_code='OWNERSHIP_UNVERIFIED'):
        fresh, job_id, container_id = self._interrupt_and_release_locks()
        path = journal.journal_path(self.run.run_dir, job_id)
        doc = json.loads(path.read_text(encoding='utf-8'))
        doc[field] = value
        path.write_text(json.dumps(doc), encoding='utf-8')
        before = len(self.runner.calls)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING', result)
        self.assertEqual(result['code'], expected_code)
        self.assertEqual(len(self.runner.calls), before)
        self.assertIn(container_id, self.runner.containers)
        self.assertTrue(path.exists())

    def test_recovery_rejects_journal_with_different_lease(self):
        self._assert_journal_mismatch('lease_id', 'lease-' + 'f' * 32)

    def test_recovery_rejects_journal_with_different_phase(self):
        self._assert_journal_mismatch('phase', 'test')

    def test_recovery_rejects_unbound_v1_journal(self):
        self._assert_journal_mismatch(
            'schema_version', 1, expected_code='RECOVERY_JOURNAL_UNSUPPORTED')

    def test_failed_job_waits_for_workspace_cleanup_before_tombstone(self):
        from tools.controller.workspace import BuildWorkspace
        self.runner.fail_on_prefix = ('cmake', '--build')
        with mock.patch.object(
                BuildWorkspace, 'cleanup', return_value='CLEANUP_PENDING'):
            job = self.run.submit(self.manager)
        self.assertEqual(job.status, 'BUILD_FAILED', job.as_dict())
        self.assertEqual(job.workspace_cleanup, 'CLEANUP_PENDING')
        path = journal.journal_path(self.run.run_dir, job.job_id)
        self.assertTrue(path.exists())
        self.assertNotEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')
        reconciled = self.manager.reconcile(job.job_id)
        self.assertEqual(reconciled.status, 'BUILD_FAILED')
        self.assertEqual(reconciled.workspace_cleanup, 'CLEAN')
        self.assertFalse(path.exists())
        self.assertEqual(
            self.authority.get_attempt(job.job_id)['state'], 'RECONCILED')

    def test_stale_manager_cannot_tombstone_newer_attempt(self):
        class Interrupt(BaseException):
            pass
        original_handle = self.runner.handle
        def interrupted(argv):
            result = original_handle(argv)
            if argv[1] == 'create':
                raise Interrupt()
            return result
        self.runner.handle = interrupted
        with self.assertRaises(Interrupt):
            self.run.submit(self.manager)
        old_record = next(iter(self.manager._jobs.values()))
        old_attempt = self.authority.get_attempt(old_record.job_id)
        owner = old_record.attempt_owner_token
        self.authority.reconcile_attempt(
            old_record.job_id, owner_token=owner,
            attempt_id=old_attempt['attempt_id'],
            lease_id=old_attempt['lease_id'])
        new_attempt_id = 'job-' + 'f' * 32
        newer = {
            'job_id': old_record.job_id, 'attempt_id': new_attempt_id,
            'run_id': old_record.run_id, 'plan_id': old_record.plan_id,
            'phase': 'test', 'container_name': 'rtc-' + 'f' * 32,
            'resource_id': None, 'owned_ids': [], 'remaining': [],
            'state': 'CREATING', 'cleanup': 'NOT_APPLICABLE',
            'started': False,
        }
        self.authority.record_attempt(
            old_record.job_id, newer, owner_token=owner, lease_id='lease-new')
        self.assertFalse(self.manager._settle_attempt_authority(old_record))
        stored = self.authority.get_attempt(old_record.job_id)
        self.assertEqual(stored['attempt_id'], new_attempt_id)
        self.assertEqual(stored['state'], 'CREATING')
        self.assertFalse(stored.get('reconciled', False))



class RecoveryTrustRegressionTests(unittest.TestCase):
    def _setup(self):
        case = RealPathDockerRestartTests(
            'test_real_submit_interrupt_then_fresh_instance_reclaims_actual_container')
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def _interrupt(self, case):
        class Interrupt(BaseException):
            pass
        original = case.runner.handle
        creates = []
        def handle(argv):
            result = original(argv)
            if argv[1] == 'create':
                creates.append(result.stdout.strip())
                raise Interrupt()
            return result
        case.runner.handle = handle
        with self.assertRaises(Interrupt):
            case.run.submit(case.manager)
        return creates

    def test_altered_signed_attempt_ownership_is_rejected_without_container_side_effect(self):
        case = self._setup()
        creates = self._interrupt(case)
        state_path = case.store / 'state.json'
        doc = json.loads(state_path.read_text(encoding='utf-8'))
        job_id = next(iter(doc['attempts']))
        doc['attempts'][job_id]['container_name'] = 'rtc-' + 'f' * 32
        state_path.write_text(json.dumps(doc), encoding='utf-8')
        os.chmod(state_path, 0o600)
        from tools.controller.approval import ApprovalError
        before = len(case.runner.calls)
        with self.assertRaises(ApprovalError) as caught:
            case.run.jobs(build_executor=None, test_executor=None,
                          runner=case.runner)
        self.assertEqual(caught.exception.code, 'APPROVAL_STORE_TAMPERED')
        self.assertEqual(len(case.runner.calls), before)
        self.assertIn(creates[0], case.runner.containers)

    def test_pending_name_must_match_owner_and_attempt_not_just_suffix(self):
        case = self._setup()
        creates = self._interrupt(case)
        state = json.loads((case.store / 'state.json').read_text(encoding='utf-8'))
        job_id = next(iter(state['attempts']))
        attempt = state['attempts'][job_id]
        # Simulate a different owner reaching the exact trusted name: name alone is not enough.
        container_id = creates[0]
        doc = case.runner.containers[container_id]
        doc['Config']['Labels']['rtc.controller.owner'] = 'owner-' + 'a' * 32
        fresh = case.run.jobs(build_executor=None, test_executor=None,
                              runner=case.runner)
        calls_before = len(case.runner.calls)
        result = fresh.recover(job_id=job_id)
        self.assertEqual(result['cleanup'], 'CLEANUP_PENDING')
        self.assertIn(container_id, case.runner.containers)
        self.assertEqual(case.runner.containers[container_id]['Id'], container_id)
        self.assertFalse(any(argv[1] == 'rm'
                             for argv, _timeout in case.runner.calls[calls_before:]))


class AttemptOwnershipContractTests(unittest.TestCase):
    def setUp(self):
        from tools.controller.approval import ApprovalAuthority
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.authority = ApprovalAuthority(store_dir=Path(self.tmp.name) / 'state')
        self.owner = self.authority.controller_owner_token()
        self.job_id = 'job-' + 'a' * 32

    def _record(self, suffix, lease):
        return {
            'job_id': self.job_id,
            'attempt_id': 'job-' + suffix * 32,
            'plan_id': 'p' * 64,
            'state': 'CREATE_FAILED',
            'cleanup': 'NOT_APPLICABLE',
            'owned_ids': [],
            'remaining': [],
            'resource_id': None,
        }

    def test_reconciled_tombstone_allows_new_attempt_and_new_lease(self):
        first = self._record('b', 'lease-old')
        self.authority.record_attempt(
            self.job_id, first, owner_token=self.owner, lease_id='lease-old')
        self.authority.reconcile_attempt(
            self.job_id, owner_token=self.owner,
            attempt_id=first['attempt_id'], lease_id='lease-old')
        second = self._record('c', 'lease-new')
        second['state'] = 'CREATING'
        stored = self.authority.record_attempt(
            self.job_id, second, owner_token=self.owner, lease_id='lease-new')
        self.assertEqual(stored['attempt_id'], second['attempt_id'])
        self.assertEqual(stored['lease_id'], 'lease-new')
        from tools.controller.approval import ApprovalError
        with self.assertRaises(ApprovalError) as caught:
            self.authority.reconcile_attempt(
                self.job_id, owner_token=self.owner,
                attempt_id=first['attempt_id'], lease_id='lease-old')
        self.assertEqual(caught.exception.code, 'ATTEMPT_CONFLICT')
        third = self._record('d', 'lease-new')
        third['state'] = 'CREATING'
        with self.assertRaises(ApprovalError) as caught:
            self.authority.record_attempt(
                self.job_id, third, owner_token=self.owner,
                lease_id='lease-new')
        self.assertEqual(caught.exception.code, 'ATTEMPT_CONFLICT')

    def test_confirmed_unresourced_create_failure_allows_same_lease_retry(self):
        first = self._record('b', 'lease-once')
        self.authority.record_attempt(
            self.job_id, first, owner_token=self.owner, lease_id='lease-once')
        second = self._record('c', 'lease-once')
        second['state'] = 'CREATING'
        stored = self.authority.record_attempt(
            self.job_id, second, owner_token=self.owner, lease_id='lease-once')
        self.assertEqual(stored['attempt_id'], second['attempt_id'])


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Campaign planning and sealed evidence checks; no remote jobs or credentials."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmarks'))
import run_all as campaign
from hal_fleet.benchmark_guard import SCHEMA, seal_batch, verify_batch
from hal_fleet.common import Error, atomic_json, canonical, digest


def matrix_fixture(root, profile, cases, jobs=4, repeats=1, concurrencies=(1,), miss=False):
    root.mkdir(parents=True)
    mode, isolation, cache, architecture = campaign.PROFILES[profile]
    experiment_id = digest(str(root).encode())
    fingerprint = dict(execution_architecture=architecture, mode=mode, isolation=isolation,
                       management=dict(experiment_id=experiment_id, management_instance='fixture-service'),
                       workloads=[dict(name=case, sha256=digest(case.encode())) for case in cases])
    profile_hash = digest(canonical(fingerprint).encode())
    runtime = dict(configuration={'workload_isolation': isolation}, tenant_limits={}, host_sha256='fixture')
    planned = [('startup', 'startup', len(cases), 1)]
    for r, q, policy in campaign.matrix_plan(repeats, mode, concurrencies, cache):
        label = f'r{r}-{policy}-q{q}'
        if profile == 'agent':
            planned.append((label + '-warmup', 'warmup', len(cases), 1))
        planned.append((label, 'measured', jobs, q))
    entries = []
    for label, phase, count, q in planned:
        folder = root / label
        folder.mkdir()
        metadata = dict(experiment_id=experiment_id, batch_id=label, phase=phase, profile_sha256=profile_hash)
        status = 'bypass' if profile == 'native' else 'hit'
        if miss and phase == 'measured' and profile == 'agent':
            status = 'miss'
        config = dict(**metadata, fingerprint=fingerprint, runtime_configuration=runtime,
                      session=dict(mode=mode, isolation=isolation, execution_architecture=architecture,
                                   attestation_verified=profile == 'agent'),
                      cases=cases, cache=cache, jobs=count, concurrency=q)
        rows = [dict(**metadata, job_id=f'{experiment_id}/{label}/{i}', trial_index=i,
                     case=cases[i % len(cases)], status='completed', client_result_validation='passed',
                     attestation_verified=profile == 'agent', response={'agent': dict(**runtime,
                         execution_mode=mode, cache_policy=cache, cache_status=status, audit_collected=True)})
                for i in range(count)]
        summary = dict(**metadata, requested=count, completed=count, not_submitted=0, failed_or_unknown=0,
                       cache_status_counts={status: count}, session_refresh_count=0,
                       batch_wall_ms=1000, completed_jobs_per_second=count,
                       contamination_detected=False, valid_for_comparison=True)
        atomic_json(folder / 'config.json', config)
        atomic_json(folder / 'summary.json', summary)
        (folder / 'jobs.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in rows))
        seal_batch(folder, metadata)
        entries.append(dict(**metadata, path=label, valid_for_comparison=True))
    atomic_json(root / 'experiment.json', dict(schema=SCHEMA, experiment_id=experiment_id, state='complete',
        mode=mode, isolation=isolation, cases=cases, fingerprint=fingerprint, runtime_configuration=runtime, batches=entries))
    atomic_json(root / 'matrix-protocol.json', dict(record_startup=True, cache_policies=[cache],
        jobs_per_batch=jobs, repeats=repeats, concurrencies=list(concurrencies), fully_warmed=profile == 'agent'))


class CampaignTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_default_counts_and_fixed_profiles_without_network_or_output(self):
        for profile in ('native', 'agent'):
            output = io.StringIO()
            with redirect_stdout(output), patch.object(campaign.subprocess, 'run') as run:
                campaign.main([profile, '--client', 'unused', '--output', str(self.root / profile), '--plan'])
            run.assert_not_called()
            plan = json.loads(output.getvalue())
            self.assertEqual((plan['planned_matrices'], plan['planned_measured_jobs']), (16, 21600))
            self.assertEqual((plan['jobs_per_batch'], plan['repeats'], plan['concurrencies']), (150, 3, [1, 2, 4]))
            self.assertEqual(len(plan['tasks'][0]['cases']), 15)
            self.assertTrue(all(len(item['cases']) == 1 for item in plan['tasks'][1:]))
            for item in plan['tasks']:
                command = item['command']
                if profile == 'agent':
                    self.assertEqual(command[command.index('--cache') + 1], 'reuse')
                else:
                    self.assertNotIn('--cache', command)
                self.assertEqual('--fully-warmed' in command, profile == 'agent')
                self.assertIn('--record-startup', command)
            self.assertFalse((self.root / profile).exists())
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            campaign.main(['native', '--client', 'unused', '--output', 'unused', '--cache', 'reuse', '--plan'])

    def test_parameter_values_are_configurable_and_counts_derive_from_them(self):
        output = io.StringIO()
        with redirect_stdout(output):
            campaign.main(['native', '--client', 'unused', '--output', 'unused', '--workloads', 'a,b',
                           '--jobs', '12', '--repeats', '2', '--concurrencies', '1,4', '--plan'])
        plan = json.loads(output.getvalue())
        self.assertEqual(plan['planned_measured_jobs'], 3 * 12 * 2 * 2)

    def test_phases_and_populations_remain_distinct(self):
        for profile in ('native', 'agent'):
            root = self.root / profile
            matrix_fixture(root, profile, ['a', 'b'])
            evidence, _, _, ids = campaign.verify_matrix(root, profile, ['a', 'b'], 4, 1, (1,))
            self.assertEqual(evidence['measured_jobs'], 4)
            self.assertEqual(evidence['startup_jobs'], 2)
            self.assertEqual(evidence['warmup_jobs'], 2 if profile == 'agent' else 0)
            self.assertEqual(len(ids), 8 if profile == 'agent' else 6)
            with self.assertRaisesRegex(Error, 'not measured'):
                verify_batch(root / 'startup')
            self.assertFalse(verify_batch(root / 'startup', expected_phase='startup')['eligible_for_measurement'])

    def test_warm_cache_miss_is_rejected_without_removing_evidence(self):
        root = self.root / 'agent'
        matrix_fixture(root, 'agent', ['a'], miss=True)
        with self.assertRaisesRegex(Error, 'Cache/session'):
            campaign.verify_matrix(root, 'agent', ['a'], 4, 1, (1,))
        self.assertTrue((root / 'r1-reuse-q1/jobs.jsonl').exists())

    def test_changed_evidence_and_unreleased_lease_are_rejected(self):
        root = self.root / 'native'
        matrix_fixture(root, 'native', ['a'])
        path = root / 'experiment.json'
        experiment = json.loads(path.read_text())
        atomic_json(path, dict(experiment, lease_release_error='fixture failure'))
        with self.assertRaisesRegex(Error, 'release'):
            campaign.verify_matrix(root, 'native', ['a'], 4, 1, (1,))
        atomic_json(path, experiment)
        with (root / 'startup/jobs.jsonl').open('a') as stream:
            stream.write('{}\n')
        with self.assertRaisesRegex(Error, 'file changed'):
            campaign.verify_matrix(root, 'native', ['a'], 4, 1, (1,))

    def test_all_matrices_are_verified_and_failures_stop_without_retry(self):
        for fail in (False, True):
            root = self.root / str(fail)
            count = 0

            def execute(argv, **kwargs):
                nonlocal count
                count += 1
                if fail and count == 2:
                    raise subprocess.CalledProcessError(1, argv)
                selected = argv[argv.index('--workloads') + 1].split(',')
                destination = Path(argv[argv.index('--output') + 1])
                matrix_fixture(destination, 'native', selected)

            args = ['native', '--client', 'unused', '--output', str(root), '--workloads', 'a,b',
                    '--jobs', '4', '--repeats', '1', '--concurrencies', '1']
            with patch.object(campaign.subprocess, 'run', side_effect=execute), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                if fail:
                    with self.assertRaises(subprocess.CalledProcessError):
                        campaign.main(args)
                else:
                    self.assertEqual(campaign.main(args), 0)
            report = json.loads((root / 'campaign.json').read_text())
            self.assertEqual(report['state'], 'failed' if fail else 'complete')
            self.assertEqual(count, 2 if fail else 3)
            self.assertTrue((root / 'mixed/startup/jobs.jsonl').exists())
            if fail:
                self.assertEqual(report['tasks'][1]['state'], 'failed')
            if not fail:
                self.assertEqual(report['verified_measured_jobs'], 12)


if __name__ == '__main__':
    unittest.main(verbosity=2)

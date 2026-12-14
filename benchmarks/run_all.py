#!/usr/bin/env python3
"""One mixed matrix plus one matrix per function, with or without the Wasm agent.

Provider independent; uses an already deployed, enrolled client. Preserves startup
and warm-up evidence, stops on failures, and never retries or switches services.
"""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reference import NAMES
from run_matrix import concurrency_levels, matrix_plan
from hal_fleet.benchmark_guard import SCHEMA, verify_batch
from hal_fleet.common import Error, atomic_json, canonical, digest, parse, require

PROFILES = {
    'agent': ('wasm', 'per-user-container', 'reuse', 'hal-managed-agent-v2'),
    'native': ('native', 'in-process', 'bypass', 'hal-native-audited-v1'),
}


def workload_names(value):
    names = value.split(',')
    if not names or len(set(names)) != len(names) or not all(re.fullmatch(r'[a-z0-9][a-z0-9-]*', n) for n in names):
        raise argparse.ArgumentTypeError('Choose unique comma-separated catalog workload names')
    return names


def tasks(cases):
    return [('mixed', cases)] + [('functions/' + case, [case]) for case in cases]


def command(args, cases, destination):
    mode, isolation, cache, _ = PROFILES[args.profile]
    result = [sys.executable, '-B', str(ROOT / 'benchmarks/run_matrix.py'),
              '--client', str(args.client), '--workloads', ','.join(cases),
              '--jobs', str(args.jobs), '--repeats', str(args.repeats),
              '--concurrencies', ','.join(map(str, args.concurrencies)),
              '--expect-mode', mode, '--expect-isolation', isolation,
              '--record-startup', '--output', str(destination)]
    if args.profile == 'agent':
        result.extend(['--cache', cache, '--fully-warmed'])
    return result


def verify_matrix(root, profile, cases, jobs, repeats, concurrencies):
    """Verify phases and populations separately; return evidence, not just a marker."""
    mode, isolation, cache, architecture = PROFILES[profile]
    root = Path(root)
    experiment = parse((root / 'experiment.json').read_text())
    protocol = parse((root / 'matrix-protocol.json').read_text())
    require(experiment.get('schema') == SCHEMA and experiment.get('state') == 'complete'
            and not experiment.get('error') and not experiment.get('lease_release_error'),
            'Matrix did not complete and release its reservation')
    require(experiment['mode'] == mode and experiment['isolation'] == isolation and experiment['cases'] == cases,
            'Wrong matrix profile or workload population')
    require(protocol.get('record_startup') is True and protocol['cache_policies'] == [cache]
            and protocol['jobs_per_batch'] == jobs and protocol['repeats'] == repeats
            and protocol['concurrencies'] == list(concurrencies)
            and protocol['fully_warmed'] is (profile == 'agent'), 'Matrix protocol differs from campaign')
    planned = [('startup', 'startup', len(cases), 1)]
    for repeat, concurrency, policy in matrix_plan(repeats, mode, concurrencies, cache):
        label = f'r{repeat}-{policy}-q{concurrency}'
        if profile == 'agent':
            planned.append((label + '-warmup', 'warmup', len(cases), 1))
        planned.append((label, 'measured', jobs, concurrency))
    listed = experiment['batches']
    require(len(listed) == len(planned) and {e['path'] for e in listed} == {p[0] for p in planned},
            'Missing or unexpected matrix batches')
    entries = {entry['path']: entry for entry in listed}
    fingerprint = experiment['fingerprint']
    profile_hash = digest(canonical(fingerprint).encode())
    seen_jobs, seen_batches = set(), set()
    counts = dict(measured_batches=0, measured_jobs=0, startup_batches=0, startup_jobs=0, warmup_batches=0, warmup_jobs=0)
    for label, phase, count, concurrency in planned:
        folder = root / label
        seal = verify_batch(folder, expected_phase=phase)
        require(seal['experiment_id'] == experiment['experiment_id'] and seal['profile_sha256'] == profile_hash
                and seal['batch_id'] not in seen_batches, 'Mixed or duplicate matrix batches')
        seen_batches.add(seal['batch_id'])
        entry = entries[label]
        require(entry['valid_for_comparison'] is True and
                all(entry.get(k) == seal[k] for k in ('experiment_id', 'batch_id', 'phase', 'profile_sha256')),
                'Batch differs from experiment manifest')
        config, summary = [parse((folder / name).read_text()) for name in ('config.json', 'summary.json')]
        session = config['session']
        require(config['cases'] == cases and config['jobs'] == count and config['concurrency'] == concurrency
                and config['cache'] == cache and config['fingerprint'] == fingerprint
                and config['runtime_configuration'] == experiment['runtime_configuration'], 'Matrix configuration changed')
        require(session['mode'] == mode and session['isolation'] == isolation
                and session['execution_architecture'] == architecture
                and session.get('attestation_verified') is (profile == 'agent'), 'Wrong execution session')
        require(summary['requested'] == summary['completed'] == count and summary['failed_or_unknown'] == 0
                and summary['not_submitted'] == 0, 'Incomplete benchmark batch')
        if phase == 'measured':
            require(summary['cache_status_counts'] == ({'hit': count} if profile == 'agent' else {'bypass': count})
                    and summary.get('session_refresh_count') == 0, 'Cache/session changed during measurement')
        rows = [parse(line) for line in (folder / 'jobs.jsonl').read_text().splitlines()]
        require(Counter(row['case'] for row in rows) == Counter(cases[i % len(cases)] for i in range(count)),
                'Wrong per-function job population')
        require(Counter(row['response']['agent']['cache_status'] for row in rows) == summary['cache_status_counts'],
                'Cache counts differ from job records')
        for row in rows:
            require(row['job_id'] not in seen_jobs, 'Duplicate job ID across matrix phases')
            seen_jobs.add(row['job_id'])
            result = row['response']['agent']
            require(row['status'] == 'completed' and result['execution_mode'] == mode
                    and result['cache_policy'] == cache and result.get('audit_collected') is True
                    and row.get('attestation_verified') is (profile == 'agent'), 'Wrong job execution or audit profile')
        counts[phase + '_batches'] += 1
        counts[phase + '_jobs'] += count
    # Keep one deployment/build/policy throughout the campaign. The experiment
    # ID and selected subset change between matrices; other provenance does not.
    deployment = copy.deepcopy(fingerprint)
    selected = deployment.pop('workloads')
    deployment['management'].pop('experiment_id')
    return counts, deployment, selected, seen_jobs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', choices=tuple(PROFILES),
                        help='agent: with the Wasm orchestration agent; native: without it')
    parser.add_argument('--client', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='New campaign directory; previous attempts are never overwritten')
    parser.add_argument('--workloads', type=workload_names, default=list(NAMES),
                        help='Default: the 15 compute functions; supply approved names for another suite')
    parser.add_argument('--jobs', type=int, default=150)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--concurrencies', type=concurrency_levels, default=(1, 2, 4))
    parser.add_argument('--plan', action='store_true', help='Print commands and counts without contacting services or creating output')
    args = parser.parse_args(argv)
    require(1 <= args.jobs <= 100000 and 1 <= args.repeats <= 20, 'Invalid job/repetition count')
    require(args.jobs % len(args.workloads) == 0, 'Use a job count divisible by the number of functions for balanced mixed batches')
    matrices = tasks(args.workloads)
    measured_per_matrix = args.jobs * args.repeats * len(args.concurrencies)
    commands = [(label, cases, command(args, cases, args.output / label)) for label, cases in matrices]
    campaign = dict(version=1, profile=args.profile, cache=PROFILES[args.profile][2], state='planned',
                    jobs_per_batch=args.jobs, repeats=args.repeats, concurrencies=list(args.concurrencies),
                    workloads=args.workloads, planned_matrices=len(matrices),
                    planned_measured_jobs=len(matrices) * measured_per_matrix,
                    tasks=[dict(label=label, cases=cases, command=cmd, state='pending') for label, cases, cmd in commands])
    if args.plan:
        print(json.dumps(campaign, indent=2))
        return 0
    args.output.mkdir(parents=True, exist_ok=False)
    path = args.output / 'campaign.json'
    campaign['state'] = 'running'
    atomic_json(path, campaign, exclusive=True)
    seen_jobs, deployment, rules = set(), None, None
    try:
        for item in campaign['tasks']:
            item['state'] = 'running'
            atomic_json(path, campaign)
            print('$ ' + shlex.join(item['command']), flush=True)
            subprocess.run(item['command'], check=True)
            evidence, current, selected, job_ids = verify_matrix(args.output / item['label'], args.profile,
                item['cases'], args.jobs, args.repeats, args.concurrencies)
            if deployment is None:
                deployment, rules = current, {row['name']: row for row in selected}
            require(current == deployment and all(rules.get(row['name']) == row for row in selected),
                    'Deployment, build, user or workload policy changed between matrices')
            require(not (job_ids & seen_jobs), 'Job IDs repeated across campaign matrices')
            seen_jobs.update(job_ids)
            item.update(state='verified', evidence=evidence)
            atomic_json(path, campaign)
    except BaseException as exc:
        campaign.update(state='interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed',
                        error=str(exc) or type(exc).__name__)
        if item['state'] != 'verified':
            item['state'] = campaign['state']
        atomic_json(path, campaign)
        print('Stopped; evidence retained. No retry or later matrix started. Report: ' + str(path), file=sys.stderr)
        raise
    campaign.update(state='complete', verified_matrices=len(matrices),
                    verified_measured_jobs=sum(item['evidence']['measured_jobs'] for item in campaign['tasks']))
    atomic_json(path, campaign)
    print('Verified ' + str(campaign['verified_measured_jobs']) + ' measured jobs. Startup/warm-up records retained separately.')
    print('Campaign report: ' + str(path))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (Error, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('Benchmark campaign stopped: ' + str(exc), file=sys.stderr)
        raise SystemExit(1)

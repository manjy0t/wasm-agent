# Workloads and benchmarks

Selected historical results for all three deployments are in
[published/README.md](published/README.md), with all 15 compute functions,
mixed and individual matrices, concurrency 1/2/4, and retained preparation records.
Use [CONFIGURATION.md](../CONFIGURATION.md) to distinguish current defaults
from the settings used for those experiments.

The managed agent and audited native profiles both persist signed execution
events and collect them at management. Their remaining architectural costs
differ; a comparison measures the full setups, not the cost of Wasm alone.

Each workload is a separate compiled Wasm component. It performs deterministic computation in the guest and returns a small checksum or digest. Python reference implementations calculate expected answers independently; the build checks native Rust answers against them. The fleet integration test also executes all 15 actual Wasm components and checks their answers.

| Workload | Work performed |
|---|---|
| `matrix-multiply` | Multiply two 96 by 96 integer matrices |
| `integer-sort` | Sort 32,768 generated integers and checksum the result |
| `prime-sieve` | Find primes up to 500,000 and return count and sum |
| `dijkstra` | Shortest paths over 384 vertices with eight edges per vertex |
| `floyd-warshall` | All-pairs shortest paths over 96 vertices |
| `knapsack` | Dynamic programming for 200 items and capacity 20,000 |
| `edit-distance` | Compare two generated strings of length 1,024 |
| `kmeans` | Cluster 4,096 integer points into eight clusters for 12 iterations |
| `nbody-integer` | Run a deterministic 128-body, 30-step integer toy simulation |
| `image-convolution` | Apply a 5 by 5 filter to a 256 by 256 generated image |
| `pagerank` | Perform 30 fixed-point iterations over a 512-vertex graph |
| `json-aggregation` | Serialize, parse and aggregate 12,000 records into 64 groups |
| `rle-roundtrip` | Compress and decompress 65,536 bytes and verify the round trip |
| `merkle-tree` | Hash 1,024 leaves of 1 KiB and build a SHA-256 Merkle tree |
| `pbkdf2-sha256` | Derive 32 bytes with 10,000 HMAC-SHA-256 iterations |

The simulation is a benchmark, not a scientific model. The PBKDF2 iteration count is a fixed test size, not a password-storage recommendation. All inputs are generated inside the component because the current launch ABI has no application-input argument. These guest computations measure different work from the earlier tiny HAL-call benchmarks.

Source: `guest/src/lib.rs`; reference: `reference.py`; build: `build.py`; outputs: `artifacts/manifest.json` and hash-named `.wasm` files. Build on the operator machine with:

```bash
python3 benchmarks/build.py --install-target
```

Then publish and onboard using [FLEET.md](../FLEET.md).

## Original HAL-call fixtures

`../tests/workloads/function0.wasm` through `function4.wasm` are the original
SHA-256, SHA-512, random, platform and clock fixtures. `../workloads.json`
records their sizes, hashes and result checks for the local test harness.
It is not a fleet publication manifest. Fleet catalog names and platform-specific
expected outputs must match the operator-approved publication. Do not assume
that a `platform-amd` or `platform-intel` catalog entry already exists.

## Before a benchmark

Build and deploy matching code deliberately. Publish the selected workloads,
register the user and approve their grant. Check that management and execution
serve the intended agent or audited-native profile; changing a client JSON file
does not switch services. Keep machine load, client/network path, CPU limits and
workload rules documented. Do not run setup or tests during measurement.

Create a separate client file for each profile from the existing enrolled key:

```sh
.venv/bin/python fleet.py client-profile --client state/alice.json \
  --mode wasm --output state/alice-agent.json

.venv/bin/python fleet.py client-profile --client state/alice.json \
  --mode native --output state/alice-native.json
```

These files preserve the user identity and pin the expected execution architecture.
They refuse to overwrite existing output files. Use a new output path if needed.

## Parameters and job counts

The symbols describe configurable parameters. Their values below are the settings
used for the 15-function comparison, not definitions that require those values in
every future experiment.

| Parameter or term | Meaning | Setting in this comparison |
|---|---|---|
| `q` | Maximum number of outstanding job requests | 1, 2 and 4, tested separately |
| `N` | Number of measured jobs in one batch | 150 |
| `r` | Number of repetitions at each concurrency setting | 3 |
| Batch | One group of `N` measured jobs at one fixed `q` | 150 jobs |
| Matrix | All selected concurrency settings, each repeated `r` times | 150 × 3 repetitions × 3 concurrency settings = 1,350 jobs |
| Mixed compute matrix | Each batch cycles through all 15 compute functions | 10 jobs per function per batch; 90 per function across the matrix |
| Individual-function matrix | Each batch runs only one named function | 150 jobs of that function per batch; 1,350 across its matrix |
| Per profile, per deployment | One mixed matrix plus 15 separate individual-function matrices | 16 × 1,350 = 21,600 measured jobs |
| Per deployment, both profiles | Agent and native in one evaluated environment | 2 × 21,600 = 43,200 measured jobs |
| Across three deployments | Both profiles in each of three evaluated environments | 3 × 43,200 = 129,600 selected measured jobs |

For example, one matrix has 450 measured jobs at `q=1`, another 450 at `q=2`,
and another 450 at `q=4`. The mixed and individual matrices are separate runs:
one measures a mixture of functions; the other measures a particular function.
An execution profile means agent or native (without the Wasm orchestration agent). A deployment means the
evaluated environment, such as Google Cloud Intel TDX, AWS AMD SEV-SNP or
VoltageGPU AMD SEV-SNP; the two profiles can use separate VMs in that environment.

These totals exclude startup, warm-up, failed and superseded attempts. They cover
the 15 compute functions, not the five small HAL-call fixtures. Changing `N`, `r`,
the concurrency list or selected functions changes the totals.

## Complete campaign: mixed plus individual functions

`run_all.py` is the provider-independent entry point. It runs one mixed matrix
followed by one matrix for each of the 15 compute functions. Select the agent or
native profile; the script applies that profile's benchmark settings.
Its defaults are 150 measured jobs per batch, three repetitions, and `q=1,2,4`.

First print the commands and counts without submitting jobs:

```sh
.venv/bin/python benchmarks/run_all.py agent \
  --client state/alice-agent.json --output results/agent-compute15 --plan
```

Then run the required profile against its already configured services:

```sh
.venv/bin/python benchmarks/run_all.py agent \
  --client state/alice-agent.json \
  --output "results/agent-compute15-$(date -u +%Y%m%dT%H%M%SZ)"

.venv/bin/python benchmarks/run_all.py native \
  --client state/alice-native.json \
  --output "results/native-compute15-$(date -u +%Y%m%dT%H%M%SZ)"
```

Use separate client/deployment configurations when running the two profiles in
parallel. The script does not switch services or change grants, resource limits,
cache TTLs or attestation lifetimes. Those approved settings must be suitable
for the planned batch duration. `--workloads` accepts an explicit list of approved
catalog names if your deployment uses versioned names or a different suite.
For example, the original five fixtures can still be measured separately once
published; use their actual catalog names, including the correct platform name.

Each campaign uses a new directory. Its `mixed/` and `functions/NAME/` directories
contain separate matrices. Each matrix retains `startup/` with one job per
selected function. Agent matrices also retain a separate warm-up for every
measured batch and require all measured jobs to be cache hits, with no session
renewal during measurement. Native startup jobs are also recorded separately
from measured requests.
The startup label identifies a separate preparation sample; it does not promise
a cold VM or empty caches, since services may already be running.

The campaign verifies phases, job counts, cache outcomes, unique job IDs and
consistent deployment/build/policy evidence. It stops on a failed command or
verification, retaining `campaign.json` and all evidence. It never automatically
retries a job or resumes an existing output directory. To run only a missing
matrix, use the commands below with a new output directory.

## Agent reuse matrix

With agent services active and `state/alice-agent.json` enrolled:

```sh
.venv/bin/python benchmarks/run_matrix.py \
  --client state/alice-agent.json --workloads all \
  --jobs 150 --repeats 3 --concurrencies 1,2,4 \
  --cache reuse --fully-warmed --record-startup \
  --expect-mode wasm --expect-isolation per-user-container \
  --output "results/agent-reuse-$(date -u +%Y%m%dT%H%M%SZ)"
```

This runs nine measured batches: three repeats at each of three concurrency
levels. Each batch has 150 total jobs, cycling through the selected workloads.
For exactly 15 workloads, each function runs ten times per batch and 90 times
across the matrix. `all` means all workloads in that client's approved grant;
use an explicit comma-separated list when comparing a fixed suite.

Each reuse batch has a separate warm-up with one job per selected workload.
The command above uses the all-hit protocol: `--fully-warmed` preserves the
warmed session and requires every measured job to hit, with no session renewal.
It does not extend the workload's cache TTL. Preserve an attempt that fails
this requirement rather than removing its slow jobs.

## Native matrix

After separately configuring and activating audited native services:

```sh
.venv/bin/python benchmarks/run_matrix.py \
  --client state/alice-native.json --workloads all \
  --jobs 150 --repeats 3 --concurrencies 1,2,4 \
  --record-startup --expect-mode native --expect-isolation in-process \
  --output "results/native-$(date -u +%Y%m%dT%H%M%SZ)"
```

Native means execution without the Wasm orchestration agent. It still runs Wasm
workloads, directly in the user's broker. The matrix has nine measured batches
and a separate startup batch.

To measure one function, replace `--workloads all` with its approved name, such
as `--workloads matrix-multiply`. That function then runs 1,350 measured jobs.
Use a separate output directory for each single-function or mixed-suite attempt.
The runner refuses to reuse an existing matrix directory.

## Startup and diagnostic comparisons

To record startup separately, run `fleet.py bench` with `--phase startup` and
one job per selected workload before the matrix. For one agent workload:

```sh
.venv/bin/python fleet.py bench \
  --client state/alice-agent.json --workloads matrix-multiply \
  --jobs 1 --concurrency 1 --cache reuse --phase startup \
  --expect-mode wasm --expect-isolation per-user-container \
  --output "results/agent-startup-$(date -u +%Y%m%dT%H%M%SZ)"
```

For an agent bypass/reuse comparison, use `--cache both` in the matrix. That
produces 18 measured batches for three repeats and three concurrency levels.
The runner changes batch order across repeats. This compares code reuse inside
the same agent architecture. An agent/native comparison measures different
full setups; auditing in both does not equalize isolation or resource limits.
These optional diagnostic batches are separate from the standard campaign's
agent/native comparison and its 21,600-jobs-per-profile total.

## Evidence and timing

Every batch saves `config.json`, `jobs.jsonl`, `summary.json` and `integrity.json`.
The matrix also saves `matrix-protocol.json`, `matrix.json` and `experiment.json`.
Warm-ups have their own directories and phase labels. Benchmark reservations,
build/profile pins, unique job IDs and evidence checks detect recorded changes
or competing managed requests. They do not exclude unrelated machine or network
load, or an administrator changing infrastructure outside the service.

The runner stops on a failed or unknown job and retains the attempt. It does not
retry jobs. A lost response can mean the server processed the request; do not
blindly resubmit it. Check reservations and job state before beginning a new run.

Verify a completed batch before using it:

```sh
.venv/bin/python fleet.py benchmark-verify \
  --output results/YOUR_RUN/r1-reuse-q1
```

Use each batch's directory recorded in `experiment.json`. Verify all selected batches, inspect the experiment's
completion/reservation-release state and report failed attempts as well.

- **Host time:** preparation, function execution and other work in the host request.
- **Management time:** admission, dispatch, response handling and audit work in that scope.
- **Client latency:** local request preparation/signing through response receipt and parsing,
  before local output and receipt checks.
- **Batch wall time:** job scheduling, requests, local result validation and job-record
  persistence, including session renewal during the batch.
- **Jobs/s:** successfully completed and validated jobs divided by batch wall seconds.

Client, management and host timers overlap; do not add them together. Initial
session setup, lease acquisition, separately recorded startup/warm-up jobs and
final summary generation are outside the measured batch. Report those costs
separately when describing cold-start or total experiment cost.

The generated computation rules use a five-minute cache TTL. Attestation lease
length is a separate policy setting. Expiry, broker replacement and eviction can
remove prepared code, so inspect actual hit/miss counts and session generations.
A warm-up is not a guarantee that later requests hit. The ordinary scheduler
pauses submissions, drains in-flight jobs and renews near session expiry; its
renewal time is included in batch wall time.

Use the median of repeated batch throughputs when reporting a typical rate;
retain the spread. Do not average per-batch percentiles and label the result as a
pooled percentile. Use individual job records for pooled latency statistics.
A batch's elapsed time divided by its job count is not per-request latency when
requests overlap. Keep mixed-suite and individual-function results separate:
they measure different workload populations.

The older `compare_cache.py`, `tests/measure_bypass.py`, `tests/validate_agent.py`
and `tests/validate_tenants.py` wrappers have been removed from this public copy.
Use `run_matrix.py` or `run_all.py` for deployed benchmarks, and the current
architecture test runner for software validation. The underlying regression
tests and original five HAL-call fixtures remain available.

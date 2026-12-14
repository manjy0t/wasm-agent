# Selected benchmark results

Published on 14 December 2026 from the selected reports assembled on 6 December 2026. These are historical measurements from three deployments: Google Cloud Intel TDX, AWS AMD SEV-SNP and VoltageGPU AMD SEV-SNP. They are not new measurements of the current public checkout.

**Agent** means the shared Wasm orchestration agent with its per-user gVisor worker and private compiled-code cache. **Without agent** means the audited native profile, which executes Wasm functions through native brokers. Both run Wasm workloads. “Native” does not mean the functions were rewritten as native programs.

## Scope and counting

Only the 15 compute functions are included. The five small HAL fixtures, failed or interrupted attempts, superseded runs and preparation jobs are excluded from the selected measured population. Mixed and individual-function populations are reported separately.

| Parameter | Meaning | Selected value |
|---|---|---|
| N | Number of measured jobs in one batch | 150 |
| q | Concurrent outstanding jobs | 1, 2 or 4 |
| r | Repetitions at each concurrency | 3 |
| Matrix | One population tested at every q, repeated r times | 150 × 3 concurrency settings × 3 repeats = 1,350 jobs |
| Mixed population | All 15 functions, equally represented in a batch | 10 jobs per function per batch |
| Individual population | Every job runs the same named function | 150 jobs of that function per batch |
| Profile in one deployment | One mixed matrix and 15 individual matrices | 16 × 1,350 = 21,600 jobs |
| Deployment | Agent and without-agent profiles | 43,200 jobs |
| All three deployments | Both profiles, selected compute populations | 129,600 jobs |

A latency value pools 450 requests: 150 jobs × three repetitions at the same concurrency. Throughput is the median of the three batch rates, where each rate is completed jobs divided by batch wall time. A mixed median is not the average of the individual-function medians.

## Mixed compute suite

Client latency ends after receiving and parsing the reply. Batch wall time also includes local output checks and result recording. Latency reduction = 100 × (without-agent median − agent median) / without-agent median. Throughput ratio = agent jobs/s / without-agent jobs/s. Positive reduction favours the agent.

![Measured throughput at each concurrency](mixed-throughput.svg)

### Google Cloud — Intel TDX

| q | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s | Ratio |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 408.54 | 215.11 | 47.3% | 2.28 | 4.32 | 1.90× |
| 2 | 613.03 | 213.38 | 65.2% | 3.17 | 8.35 | 2.63× |
| 4 | 783.15 | 291.96 | 62.7% | 4.90 | 12.76 | 2.61× |

### AWS — AMD SEV-SNP

| q | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s | Ratio |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 485.29 | 136.11 | 72.0% | 1.97 | 4.97 | 2.52× |
| 2 | 617.72 | 142.49 | 76.9% | 3.10 | 10.51 | 3.39× |
| 4 | 1120.96 | 173.54 | 84.5% | 3.37 | 17.22 | 5.12× |

### VoltageGPU — AMD SEV-SNP

| q | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s | Ratio |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 357.39 | 149.48 | 58.2% | 2.73 | 5.93 | 2.17× |
| 2 | 399.62 | 154.30 | 61.4% | 4.63 | 11.92 | 2.58× |
| 4 | 651.34 | 169.40 | 74.0% | 5.92 | 20.45 | 3.46× |

## Individual functions at concurrency 4

Each row below comes from a matrix containing only the named function. Each profile contributes 450 requests at q = 4. The CSV and JSON files also contain every individual result at q = 1 and q = 2. These measurements ran at different times from the mixed batches and must not replace them.

### Google Cloud — Intel TDX

| Function | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s |
|---|---:|---:|---:|---:|---:|
| matrix-multiply | 782.00 | 195.95 | 74.9% | 4.87 | 18.13 |
| integer-sort | 781.07 | 222.62 | 71.5% | 4.86 | 16.09 |
| prime-sieve | 791.58 | 253.56 | 68.0% | 4.87 | 14.69 |
| dijkstra | 780.06 | 254.95 | 67.3% | 4.86 | 14.41 |
| floyd-warshall | 784.91 | 364.81 | 53.5% | 4.89 | 10.25 |
| knapsack | 798.86 | 361.56 | 54.7% | 4.80 | 10.45 |
| edit-distance | 791.84 | 360.20 | 54.5% | 4.77 | 10.40 |
| kmeans | 781.61 | 362.97 | 53.6% | 4.89 | 10.32 |
| nbody-integer | 784.20 | 486.87 | 37.9% | 4.84 | 7.68 |
| image-convolution | 782.67 | 369.89 | 52.7% | 4.82 | 10.21 |
| pagerank | 778.41 | 475.07 | 39.0% | 4.90 | 7.84 |
| json-aggregation | 837.77 | 571.06 | 31.8% | 4.51 | 6.09 |
| rle-roundtrip | 783.27 | 466.67 | 40.4% | 4.86 | 7.91 |
| merkle-tree | 894.38 | 504.98 | 43.5% | 4.36 | 7.56 |
| pbkdf2-sha256 | 909.72 | 563.58 | 38.0% | 4.25 | 6.82 |

### AWS — AMD SEV-SNP

| Function | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s |
|---|---:|---:|---:|---:|---:|
| matrix-multiply | 1120.26 | 154.59 | 86.2% | 3.44 | 24.69 |
| integer-sort | 1124.89 | 147.62 | 86.9% | 3.40 | 26.04 |
| prime-sieve | 1133.98 | 186.82 | 83.5% | 3.38 | 20.98 |
| dijkstra | 1122.20 | 160.09 | 85.7% | 3.40 | 23.81 |
| floyd-warshall | 1127.62 | 177.67 | 84.2% | 3.44 | 21.78 |
| knapsack | 1142.80 | 238.34 | 79.1% | 3.39 | 16.11 |
| edit-distance | 1118.86 | 194.63 | 82.6% | 3.43 | 19.67 |
| kmeans | 1124.85 | 183.41 | 83.7% | 3.42 | 20.86 |
| nbody-integer | 1125.09 | 187.21 | 83.4% | 3.44 | 20.45 |
| image-convolution | 1126.45 | 195.33 | 82.7% | 3.44 | 19.75 |
| pagerank | 1243.24 | 186.92 | 85.0% | 3.03 | 20.49 |
| json-aggregation | 1261.64 | 755.05 | 40.2% | 2.93 | 5.36 |
| rle-roundtrip | 1184.73 | 191.89 | 83.8% | 3.28 | 19.98 |
| merkle-tree | 1227.59 | 272.92 | 77.8% | 3.12 | 14.18 |
| pbkdf2-sha256 | 1238.71 | 400.98 | 67.6% | 2.97 | 9.75 |

### VoltageGPU — AMD SEV-SNP

| Function | Without agent: client ms | Agent: client ms | Reduction | Without agent: jobs/s | Agent: jobs/s |
|---|---:|---:|---:|---:|---:|
| matrix-multiply | 656.59 | 202.73 | 69.1% | 5.91 | 19.04 |
| integer-sort | 659.99 | 204.11 | 69.1% | 5.77 | 18.41 |
| prime-sieve | 658.43 | 220.15 | 66.6% | 5.82 | 18.60 |
| dijkstra | 654.72 | 251.32 | 61.6% | 5.88 | 15.42 |
| floyd-warshall | 653.22 | 263.43 | 59.7% | 5.93 | 14.52 |
| knapsack | 657.93 | 283.98 | 56.8% | 5.80 | 13.77 |
| edit-distance | 790.47 | 286.30 | 63.8% | 4.67 | 13.43 |
| kmeans | 657.26 | 270.02 | 58.9% | 5.87 | 14.66 |
| nbody-integer | 662.81 | 292.70 | 55.8% | 5.78 | 13.45 |
| image-convolution | 664.69 | 292.60 | 56.0% | 5.76 | 13.36 |
| pagerank | 685.41 | 284.49 | 58.5% | 5.50 | 14.03 |
| json-aggregation | 676.55 | 311.13 | 54.0% | 5.55 | 11.40 |
| rle-roundtrip | 680.91 | 301.42 | 55.7% | 5.51 | 13.18 |
| merkle-tree | 698.01 | 301.66 | 56.8% | 5.30 | 12.79 |
| pbkdf2-sha256 | 764.63 | 299.47 | 60.8% | 4.88 | 12.65 |

## Startup and warm-up records

All selected measured agent jobs were cache hits. The campaign warmed each selected function before its measured batch. Authorization, policy enforcement, fresh Wasm Store creation, execution, result checks and mandatory audit handling still occurred for measured jobs. Preparation is excluded to measure steady-state service. These results do not describe first-request latency.

The table aggregates retained preparation records associated with the selected compute matrices. An absent phase means no corresponding record was present in the source summary; it does not mean zero initialization cost. A phase named startup may encounter an already running worker or cached component. These wall times exclude provisioning, image installation and any session preparation outside the recorded batches.

| Deployment | Profile | Phase | Batches | Jobs | Total recorded wall time (s) |
|---|---|---|---:|---:|---:|
| AWS — AMD SEV-SNP | agent | warmup | 144 | 270 | 93.30 |
| Google Cloud — Intel TDX | agent | startup | 12 | 26 | 18.78 |
| Google Cloud — Intel TDX | agent | warmup | 144 | 270 | 235.09 |
| Google Cloud — Intel TDX | without-agent | startup | 16 | 30 | 23.34 |
| VoltageGPU — AMD SEV-SNP | agent | startup | 16 | 30 | 18.17 |
| VoltageGPU — AMD SEV-SNP | agent | warmup | 144 | 270 | 89.10 |
| VoltageGPU — AMD SEV-SNP | without-agent | startup | 16 | 30 | 17.77 |

## Conditions and limits

| Setting | Google Cloud Intel TDX | AWS AMD SEV-SNP | VoltageGPU AMD SEV-SNP |
|---|---|---|---|
| Execution resources | 8 available vCPUs reported | m6a.2xlarge, 8 vCPU, 32 GiB | CPU Medium AMD, 8 vCPU, advertised 107 GB RAM |
| Topology | Profiles measured sequentially on the execution VM | Separate execution VMs and work orchestrators; shared identity/files | Separate execution VMs and work orchestrators; shared identity/file hosts |
| Agent code-cache lifetime | 5 minutes | 24 hours | 24 hours |
| Attested session lifetime | 5 minutes in the selected historical runs | 3 hours | 3 hours |
| Agent worker quota | 2 CPUs, 1 GiB per user | 2 CPUs, 1 GiB per user | 2 CPUs, 1 GiB per user |

The without-agent broker did not have an equivalent per-user container quota. The deployments also differ in hardware, network paths, audit-history size, scheduling and measurement time. AWS and VoltageGPU used separate lanes, but shared services can still cause contention. VoltageGPU campaigns overlapped; some later native matrices ran after the agent campaign ended. This was not a randomized, resource-matched crossover experiment.

These figures compare the complete deployed profiles. They do not attribute an improvement solely to the agent, isolate a hardware or cloud-provider effect, or establish a reduction in security-function deployment time. The agent’s reuse of compiled code is part of the measured design.

The VoltageGPU experiment verified fresh AMD hardware evidence and explicitly accepted the provider-supplied image. That was a benchmark-specific software trust decision, without an independent reference-image check. The current public implementation requires an approved measured-boot policy and does not include that experiment-only approval path. A false attestation flag in the without-agent profile is not a failed agent attestation; that profile did not use the attested-agent protocol.

Client, work-orchestrator and host times overlap and must not be added. In the measured implementation, the reported orchestrator timer ends before final result storage and history cleanup. Client time minus orchestrator time therefore includes unreported server work as well as network/client overhead. Component timing summaries in timings.csv use their recorded population; adding medians does not reconstruct a total.

## Data and provenance

- [comparisons.csv](comparisons.csv) and [comparisons.json](comparisons.json): 144 comparisons, all populations and concurrencies.
- [batches.csv](batches.csv): 864 measured batch rates and wall times, 150 completed jobs each.
- [timings.csv](timings.csv): available timing distributions, by deployment, profile, population and concurrency; empty cells mean not recorded in the source summary.
- [preparation.csv](preparation.csv): retained startup/warm-up aggregates per matrix and phase. Blank container-start cells mean unavailable, not zero.
- [selection.json](selection.json): the 96 selected matrices and job-count scope.
- [provenance.json](provenance.json): SHA-256 identifiers of the retained source reports and aggregate snapshots.

The export contains allowlisted measurements only. Raw job receipts, private deployment addresses, local paths, credentials and audit databases are not published. Report hashes identify the source snapshots; they do not let a reader independently verify hardware evidence or every original job. Failures and earlier attempts remain in the private experiment archive and are not represented as successful rows here.

For new experiments, use [the campaign guide](../README.md) and record the actual [configuration](../../CONFIGURATION.md). The current public source has evolved since these snapshots; identical performance is not implied.

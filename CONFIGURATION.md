# Current configuration and experiment settings

The work orchestrator selects compatible, verified execution targets. The native
HAL enforces the installed policies and limits. Configuration files supply values
to that implementation; they do not themselves create measured boot, a hardware
attestation verifier or a sandbox.

The public source uses the role name `management` for the work orchestrator and
retains protocol/configuration fields such as `execution_architecture`. Human
documentation uses **network interface (HTTP)** for the execution service. Keep
the existing field names, service names and CLI flags in configuration files.

## Configure the services

1. **Base and HTTPS:** provision the Linux machines, install the source/native
   base and issue service certificates. `fleet.py install-hal` can run from the
   operator or work orchestrator; `fleet.py deploy` installs four roles on an
   existing inventory. Neither creates cloud VMs nor approves measurements.
2. **Identity and files:** retain the issuer and publisher keys; publish exact
   artifact hashes and rules. For the managed agent profile, configure files with
   `protected_artifacts: true` and the authorized orchestrator public key list.
3. **Execution:** install `hal-agent-runner`, the worker image and approved gVisor
   runtime. The portable profile specifies `platform`, `runner`, and
   `trusted_management_keys`. An optional `execution_url` pins its HTTPS address.
   Configuration pins the runner digest and disables non-TEE/in-process test modes.
4. **Work orchestrator:** provide its own signing-key file, the VM-level component
   `dist/orchestration-agent.wasm`, and the approved attestation policy. Use
   `execution_targets` for multiple URLs, each paired with its policy. The
   verifier and SNP codec run here, outside user workers.
5. **Activation:** `agent-deploy` verifies fresh evidence and activates the owned
   agent. It is separate from uploading the native base. Check a verified session
   and a successful result before benchmarking; `/health` only reports liveness.

The portable-profile schema is implemented in
[portable_config.py](hal_fleet/portable_config.py). Paths in a role profile are
resolved relative to that profile. `fleet.py configure-agent` previews changes;
`--apply` writes them. Existing settings are preserved where the configurator uses
defaults, so upgrading source does not necessarily change an existing deployment.
See [FLEET.md](FLEET.md) and [PORTABLE_AGENT.md](PORTABLE_AGENT.md) for exact commands.

The identity, file and work-orchestrator machines need not be confidential VMs.
They are still trusted services and must protect their keys and databases. Only
the execution target needs the configured TDX/SNP facilities. Administrative SSH
access is separate from service HTTPS and the attested application channel.

## Policy and lifetime defaults

| Setting | Current supplied value / limit | Source and meaning |
|---|---|---|
| Compute workload cache lifetime | 300,000 ms (5 minutes) | [benchmarks/build.py](benchmarks/build.py) writes it into each signed workload rule. Supported upper bound: 86,400,000 ms. |
| Compiled entries per user | 16 | Enrollment ceiling in [policy.py](hal_fleet/policy.py). |
| User cache budget | 268,435,456 bytes (256 MiB) | Enrollment ceiling; independent of cache lifetime. |
| Enrollment lifetime | 10,800 seconds (3 hours) | [lifetimes.py](hal_fleet/lifetimes.py). |
| Attested channel/session lease | Policy-selected, at most 10,800 seconds | Current Trustee templates request 3 hours. The session also expires when its grant, file credential or channel expires. |
| Signed job validity | At most 120 seconds | Separate from the attested-session lease. |
| Trustee token freshness | At most 300 seconds old, with bounded clock skew | Applies when validating an appraisal; it is not the session lifetime. |
| User concurrent jobs | 4 | Enrollment ceiling. Raising client concurrency does not raise this limit. |
| Configured active-user broker pool | 4 by default | Portable execution configuration; explicit supported range 1–64. |
| User storage | 16 MiB / 1,024 entries | Logical storage budget, scoped to user and artifact. |
| Compute workload budget | 64 MiB per Wasm memory, 1 billion fuel, 5-second timeout, 4,096-byte output | Published workload rule. |
| Broker helper job limit | 128 in the compute rules | `worker_max_jobs`; distinct from the user container's lifetime. |

An unexpired cache entry can still be lost when a worker is replaced, a broker
is evicted, policy revision changes or capacity is exceeded. Increasing cache
lifetime does not repair session churn or ensure all requests are hits. Do not
change these values during a measured matrix. Changing an approved workload rule
requires publishing/enrolling the new rule, not editing an old result file.

## Runtime and sandbox configuration

The fleet's [SETTINGS](hal_fleet/policy.py) supply 4 download slots, 2 compilation
slots, 2 compiler threads, 4 execution slots and a runtime in-flight limit of 16,
with Cranelift `speed` optimization. These are runtime settings, not a promise of
16 jobs of VM-wide capacity. User admission and worker quotas also apply. Direct
Rust CLI defaults are not interchangeable with these fleet settings.

| Worker control | Fleet setting |
|---|---|
| Runtime/profile | `hal-gvisor` / `gvisor-per-user-v1` |
| CPU and memory | 2 CPUs and 1,024 MiB per user worker |
| Process and private temporary-storage limits | 128 PIDs and 64 MiB |
| Filesystem | Read-only root; narrow IPC/configuration mounts; private writable storage |
| Network | No general network access; artifact requests go through the broker |
| Native process isolation | One gVisor sandbox per user; reused within that user |

The approved [runtime definition](src/gvisor-runtime.json) uses `systrap`,
`--network=none`, `--host-uds=all`, `--directfs=false`,
`--file-access-mounts=shared`, and `--allow-flag-override=false`. The host-socket
setting supports the specifically mounted private endpoints; it does not justify
mounting host directories or the Docker socket. Configuration inspection and
worker startup checks must pass. There is no silent fallback to a weaker runtime.

Build with the pinned Rust toolchain from [build_toolchain.py](hal_fleet/build_toolchain.py)
and the locked Wasmtime dependencies. Rebuild both sides of a changed WIT
interface. A stale component can import functions the host does not implement.

## Attestation and Trustee

[TRUSTEE.md](TRUSTEE.md) uses the prebuilt Attestation Service described in
[prebuilt-image.json](examples/trustee/prebuilt-image.json), pinned by immutable
digest. It is not necessary to compile Trustee from source for this path. Verify
the runtime configuration, service health and pinned token-signing public key;
an HTTP health response alone is not an accepted attestation.

- **TDX policy:** approved MRTD/RTMR values, debug disabled and accepted current
  collateral/TCB appraisal, with the expected report-data binding.
- **SNP policy:** approved measurement, product, VMPL 0, explicit minimum TCB,
  debug and migration disabled, and the expected report-data binding. Measurement
  fields use 48-byte lowercase hex. Intel measurements cannot be reused for AMD.
- **Both:** the work orchestrator verifies the expected signer, policy identity
  and policy digest in the fresh Trustee token. It also verifies the intended
  recipient/channel and approved software environment before releasing credentials.

The templates in [examples/trustee](examples/trustee) contain deliberate
measurement placeholders. Observing a remote measurement is not approval. This
public implementation requires `runtime_binding: approved-measured-boot` and
has no automatic provider-image acceptance mode. Its supplied Trustee adapters
support raw TDX/SNP evidence; an Azure vTPM evidence bundle is not interchangeable
with those formats. The direct DCAP adapter remains Intel-specific.

## Audit storage and lifecycle

The work orchestrator's audit store defaults to 200,000 records. The configured
`audit_max_records` must be between 1,000 and 5,000,000. Native audited services
use the same configurable record limit. The managed runner journal defaults to
256 MiB through `audit_max_bytes`. Disk space and these logical limits are separate
constraints. See [AUDIT.md](AUDIT.md) before planning a long campaign.

Audit admission reserves room for completion. Storage exhaustion blocks new jobs;
it must not be handled by deleting the audit history or silently disabling logs.
Changes to an on-disk service configuration require the appropriate controlled
service restart. A file showing a larger limit does not prove the running process
has loaded it.

Undeployment disables admission, drains jobs, collects the final signed checkpoint
and confirms cleanup. The VM's owner reservation remains. A client-profile edit
does not stop an agent or switch either service into another execution mode.
Use [the mode guide](MODE_SELECTION.md) for explicit configuration changes.

## Benchmark topology and historical parity

For concurrent agent and without-agent campaigns, use a separate execution VM and
work orchestrator for each profile. Identity and files may share hosts, but their
configuration, grants, audit state and capacity must be accounted for. Shared
services can still introduce contention. Point each client at its intended lane
and preserve profile/build/session evidence. Never point both lanes at the same
owned agent slot.

The current [campaign runner](benchmarks/README.md) provides fixed profile choices
and preserves preparation separately. `--plan` prints the planned work without
submitting jobs. It does not provision fleets or reserve cloud capacity.

The [historical result bundle](benchmarks/published/README.md) records the settings
actually used: Intel's selected runs had 5-minute cache/session lifetimes, while
AWS and VoltageGPU used 24-hour agent cache and 3-hour session lifetimes. Those
are experiment facts, not values silently applied to this checkout. Matching
those windows alone would not make hardware, isolation, resource quotas, network
paths or accumulated audit history equivalent.

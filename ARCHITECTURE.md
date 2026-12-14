# Wasm agent architecture

The work orchestrator deploys one trusted Wasm orchestration agent on each selected
confidential execution VM. The agent decides which user and workload may run and
calls the native HAL to carry out that decision. Each active user has a native
broker and a private gVisor worker. Compiled code remains inside that user's worker;
each invocation receives fresh Wasm execution state and the approved access policy.

This document describes `hal-managed-agent-v2`. The audited comparison profile is
`hal-native-audited-v1`, called **without agent** here. Historical measurements of
both profiles are in [the published results](benchmarks/published/README.md).

## Components and trust boundaries

```mermaid
flowchart TB
    U["Bob's client: private signing key"] --> O["Work orchestrator: admission, target selection, verification"]
    I["Identity: signed grants and current user status"] --> O
    O --> V["Trustee: hardware evidence appraisal"]
    O -->|"HTTPS + attested encrypted operations"| N
    subgraph VM["Confidential execution VM — Intel TDX or AMD SEV-SNP"]
        N["Network interface (HTTP): protected protocol endpoint"]
        N --> R["Native runner: Wasmtime + mandatory HAL + signed audit journal"]
        R <--> A["One trusted Wasm orchestration agent"]
        R --> B["Bob's native broker"]
        R --> C["Another user's native broker"]
        B <-->|"Bounded private messages"| W
        subgraph S["Bob's gVisor sandbox — Sentry containment"]
            W["Native worker + Wasmtime + private compiled-code cache"]
            W --> J["Fresh workload Store and instance + access policy"]
        end
        C --> X["Another user's separate sandbox and cache"]
    end
    O -->|"Request scoped artifact credential"| F["File server: approved immutable artifacts"]
    B <-->|"Authorized artifact download on a miss"| F
```

| Component | What the code does |
|---|---|
| Client | Keeps the user's private key, signs requests and checks returned receipts and configured outputs. Bob submits through this software; he does not manually verify signatures. |
| Work orchestrator | Checks identity and policy, chooses an enabled compatible target, verifies attestation, provisions the agent, dispatches jobs and collects signed audit records. The API/configuration role is still named `management`. |
| Identity service | Publishes the workload catalog and issues signed user grants. It also supplies current status/revision checks. Seeing a catalog entry does not prove a user is authorized to execute it. |
| File server | Stores hash-addressed Wasm artifacts and checks scoped, expiring access credentials for protected downloads. It does not decide the user's workload policy afresh for every download. |
| Network interface (HTTP) | The Python execution service: HTTPS transport, owner authentication, protected agent operations and lifecycle controls. It forwards to the runner through private local IPC. It is not the Rust broker. |
| Native runner | `hal-agent-runner`, using Wasmtime to instantiate the orchestration agent and provide its HAL imports. It retains privileged configuration, agent identity signing and audit persistence. |
| Wasm orchestration agent | Trusted decision code. It validates grants and signed jobs, requests the correct broker/policy and checks completion before committing the retained result. |
| Native broker | A Rust service scoped to a user. It validates the ticket, coordinates that user's worker, and supplies authorized artifacts through restricted local communication. Credentials remain outside the worker. |
| Native worker | The process inside the user's gVisor sandbox. It runs Wasmtime, holds that user's compiled code and executes the approved Wasm function. A worker is code, not another VM. |
| Wasm Store | Wasmtime's execution context: guest state, host-call context, installed policy and budgets. Creating a fresh Store does not restart the worker process or repair a compromised process. |

The orchestrator, agent, identity authority and native enforcement path are trusted.
User workloads can be malicious. Wasm policies restrict their host operations;
gVisor contains the worker's native system calls in its Sentry kernel. TDX or SNP
protects the enclosing VM within the platform's hardware threat model. These
protections apply at different boundaries and do not replace one another.

## Installation, verification and activation

Administrative setup first installs the Linux native runtime, HAL, network
interface, approved worker image and gVisor configuration. This can be initiated
by the operator or the work orchestrator's administrative account using
[`install-hal`](HAL_BASE.md). A Wasm agent cannot install a missing host HAL merely
by declaring WIT imports. Ordinary users do not receive deployment keys or SSH
administration rights.

```mermaid
sequenceDiagram
    participant O as Work orchestrator
    participant N as Network interface (HTTP)
    participant T as Trustee verifier
    participant R as Native runner / HAL
    participant A as Wasm orchestration agent
    O->>N: Signed fresh challenge, required interface and intended agent/config hashes
    N-->>O: Capabilities, channel public key and bound TEE evidence
    O->>T: Appraise evidence under the approved platform policy
    T-->>O: Signed appraisal token
    O->>O: Verify token, measurements, challenge and recipient binding
    O->>N: Encrypted agent and private configuration
    N->>R: Start the single owned runner
    R->>A: Instantiate compatible WIT world; initialize
    R->>R: Generate agent identity key in the verified VM
    R-->>O: Public identity and fresh signed proof
    O->>N: Certify the public identity; activate through the protected channel
    N->>R: Activate and persist audit event
```

The attestation report binds the challenge, VM identity, owner, destination,
capability manifest, intended agent/configuration hashes and channel public key.
The encrypted application channel is bound to the evidence; this is not a claim
that the implementation uses a TLS exporter. HTTPS certificate verification is
also required. A report produced for another challenge or recipient is rejected.

Hardware signature verification and software approval are separate requirements.
An approved image/boot policy must cover the trusted environment that loads and
enforces this runtime. Setting `runtime_binding: approved-measured-boot` does not
measure a mutable filesystem or create such a boot chain. The public verifier
does not automatically approve measurements reported by a remote machine.

The runner's agent key is a software key held by native code inside the verified
VM. The orchestrator certifies its public key and instance identity. Intel or AMD
does not directly sign that agent certificate. Neither the private identity key
nor file credentials are passed into workload Stores or worker containers.

VM ownership is persisted and the active runtime slot is locked. An expired
channel or stopped process does not allow a different orchestrator to claim the
VM. One orchestrator may manage several execution targets, each with its own
approved platform policy. Re-attestation may renew a channel to the same agent;
a runner restart creates a new agent instance and key.

## From Bob's request to the returned result

1. **Enrollment and session.** The client proves possession of Bob's private key.
   Identity supplies a signed document containing his public key, revision,
   authorized artifacts and limits. The orchestrator checks current status and
   selects an enabled verified target. It obtains a file credential scoped to
   those artifact hashes, then sends the grant and credential through the protected
   channel. The agent asks HAL to launch Bob's broker.
2. **Signed request.** Bob's client signs the exact job: identity, job ID, nonce,
   artifact hash/size, policy digest, audience, session epoch and expiry. The
   orchestrator checks the document, current identity status, request signature,
   destination and replay state before dispatch.
3. **Agent decision and HAL admission.** The network interface forwards the
   authenticated operation to the runner. Wasmtime invokes `authorize-job`.
   The agent checks Bob's key, grant, job and session binding. HAL accepts only
   the exact bound workload policy and durably records acceptance before dispatch.
4. **Broker and worker.** The runner releases the agent Store lock while the
   broker executes. The broker verifies the ticket and prepares Bob's approved
   sandbox. On a component miss, the worker requests authorized artifact bytes
   through the broker. The broker uses its scoped credential at the file server;
   digest and size checks bind the bytes to the signed job. The worker compiles
   and retains code in its private cache. A hit reuses the prepared component.
5. **Invocation.** Every job creates a fresh Store and workload instance with its
   policy and budgets installed before instantiation. Protected HAL/WASI calls
   must satisfy those permissions. Memory, fuel, time, storage and output bounds
   apply independently of whether prepared code was reused.
6. **Completion.** The broker checks response binding and bounds. The runner
   retains the result and invokes `complete-job`. After the agent's checks,
   `commit-result` commits that retained completion to the signed audit chain.
   The orchestrator verifies the receipt, job/result binding and collected audit
   checkpoint before acknowledging it. Bob's client verifies the receipt and
   configured output rule before reporting success.

```mermaid
sequenceDiagram
    participant U as Bob's client
    participant O as Work orchestrator
    participant I as Identity service
    participant H as HTTP interface → runner → agent/HAL
    participant B as Bob's broker
    participant W as Bob's gVisor worker
    participant F as File server
    U->>O: Signed job and enrollment
    O->>I: Check current user status/revision
    I-->>O: Signed status
    O->>O: Verify request, policy, target and replay; record dispatch intent
    O->>H: Protected job, original ticket and exact policy
    H->>H: Agent authorizes; HAL enforces policy and logs acceptance
    H->>B: Dispatch bound job outside the agent Store lock
    B->>W: Verified ticket and approved worker request
    alt Prepared component is missing
        W->>B: Request this authorized artifact
        B->>F: Scoped credential + artifact hash
        F-->>B: Approved artifact bytes
        B-->>W: Bytes; verify digest and compile
    else Valid component is present
        W->>W: Reuse private compiled code
    end
    W->>W: Fresh Store; enforce access profile and budgets; invoke function
    W-->>B: Bounded result with job binding
    B-->>H: Checked completion
    H->>H: Agent completes; HAL commits retained result and audit record
    H-->>O: Signed receipt and result
    O->>H: Collect and verify audit chain through completion
    H-->>O: Signed records and checkpoint
    O-->>U: Result, proof and timings
    U->>U: Verify receipt and output rule; report completed or error
```

The identity service checks authorization status; the file server checks artifact
credentials. A download is not an independent hardware attestation or a fresh
human-user authentication. Reusing an agent, broker, container or compiled
component never removes per-job signature and policy checks.

## HAL extensions and enforcement

The workload API remains `elastic:hal@0.1.0`. The VM-level agent uses a separate
`elastic:orchestration@1.1.0` world. The native runner implements its imports;
the agent implements the decision exports. The broker helper in `dist/agent.wasm`
uses another world and is not the VM-level orchestration component.

| Direction | Interface functions | Purpose |
|---|---|---|
| Runner invokes agent | `initialize`, `enroll-user`, `authorize-job`, `complete-job` | Initialize trusted decisions, accept a user grant, authorize a job and validate completion. |
| Runner invokes agent | `begin-drain`, `finish-drain` | Coordinate controlled retirement. |
| Agent calls HAL | `launch-user-broker` | Launch only the fixed native broker for the current authorized user. |
| Agent calls HAL | `apply-workload-policy` | Install the exact signed policy; no arbitrary widening. |
| Agent calls HAL | `launch-workload` | Admit only the current bound job after policy installation. |
| Agent calls HAL | `commit-result` | Commit the completion retained by native code, not an arbitrary replacement supplied by a workload. |
| Agent calls HAL | `stop-user-brokers` | Confirm broker/worker cleanup during the owner's drain. |

The agent's rights and workload rights are different. A workload profile narrows
its allowed HAL operations; it grants no broker, container or deployment
administration. The native enforcement layer checks actual calls with the
user/artifact context installed for that Store. A WIT declaration or an unused
policy library alone would not enforce access.

## Isolation, audit and failure handling

- **Worker containment:** gVisor's Sentry implements the sandbox's system-call
  environment. The approved runtime, image, mount set, no-network configuration
  and resource limits are checked. The worker has no Docker control socket,
  general network access or orchestrator signing credentials. See [GVISOR.md](GVISOR.md).
- **Scope:** all workloads of one user share that user's worker boundary and CPU/
  memory quota. Artifact-scoped storage and fresh Stores are narrower logical
  restrictions. They do not provide a separate native process or VM per job.
- **Evidence:** audit events have signatures, sequence numbers and hash links.
  The orchestrator retains checkpoints, verifies the chain and links completion
  to the exact job/result. There is no Merkle inclusion-proof API or continuous
  hardware measurement of runtime memory. See [AUDIT.md](AUDIT.md).
- **Limits:** a valid signed artifact can contain a bug. A signed receipt proves
  what the trusted runtime committed; it is not a cryptographic proof that a
  compromised worker computed an arbitrary result correctly. Expected-output
  validation covers the supplied benchmark functions, not all possible programs.
- **Failure:** full audit storage blocks admission. A timeout after submission can
  mean the job ran. Retain the job ID, result lookup and audit evidence; never
  automatically resubmit an unknown outcome.
- **Undeployment:** the owner disables new work, drains accepted jobs, collects the
  final signed checkpoint and requests confirmed cleanup. A drain timeout is not
  successful retirement. Ownership remains reserved after cleanup.

## Where to inspect the implementation

| Responsibility | Source |
|---|---|
| HTTP transport and role dispatch | [http_server.py](hal_fleet/http_server.py), [services.py](hal_fleet/services.py) |
| Attestation, encrypted channels and work-orchestrator dispatch | [portable.py](hal_fleet/portable.py), [attested_channel.py](hal_fleet/attested_channel.py), [trustee.py](hal_fleet/trustee.py) |
| Agent decisions and host contract | [agent source](orchestrator/src/lib.rs), [orchestration WIT](wit-orchestration/orchestration.wit) |
| Native runner and mandatory control calls | [orchestration.rs](src/orchestration.rs), [agent_runtime.py](hal_fleet/agent_runtime.py) |
| Broker, worker and invocation | [host.rs](src/host.rs), [containers.rs](src/containers.rs), [container_worker.rs](src/container_worker.rs), [executor.rs](src/executor.rs) |
| Audit persistence and lifecycle | [audit.rs](src/audit.rs), [audit.py](hal_fleet/audit.py), [lifecycle.py](hal_fleet/lifecycle.py) |

Use [CONFIGURATION.md](CONFIGURATION.md) for current defaults and
[PORTABLE_AGENT.md](PORTABLE_AGENT.md) for installation and lifecycle commands.

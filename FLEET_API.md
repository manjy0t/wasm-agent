# Service APIs and verified request flow

This guide describes the current `hal-managed-agent-v2` profile. The **work
orchestrator** retains the role/configuration name `management`. The execution
service is the **network interface (HTTP)**: a Python HTTPS endpoint that forwards
protected operations to the native runner. The Rust broker is a separate process.
See [ARCHITECTURE.md](ARCHITECTURE.md) for deployment and job-flow diagrams.

## Request flow

1. The client registers its public key with proof of possession and receives an
   identity-signed enrollment. Published workload names describe the catalog;
   only the signed grant describes that user's approved artifacts and policies.
2. The work orchestrator checks the current user status, selects an enabled
   target and establishes an attested agent session. It issues no workload
   credential until platform verification and agent activation have succeeded.
3. The file service issues an expiring credential for the approved artifact
   hashes to the authorized orchestrator. Enrollment through the protected
   channel gives the agent the user's public key and grant. HAL launches the
   user's broker; file credentials remain outside its workload sandbox.
4. The client signs the exact job. The work orchestrator verifies the request,
   current grant, revision, replay state and expected execution profile, and
   retains the original signed ticket when forwarding it.
5. The agent checks the job and policy. Native HAL enforces the bound policy and
   records acceptance. The broker and worker retain their ticket checks. Missing
   artifacts are obtained through the broker, which uses scoped file access.
   The file service checks that credential's expiry and artifact scope; it does
   not replace the identity service's current-user checks.
6. The worker executes a fresh Wasm instance under its mandatory rights and
   limits. The broker checks the response; the agent completes the job and HAL
   commits the retained result. The work orchestrator verifies the signed proof
   and audit chain before acknowledging it. The client checks the receipt and
   configured output rule.

## User and artifact endpoints

| Service | Endpoint | Purpose |
|---|---|---|
| Every role | `GET /health` | Service liveness; no attestation claim. |
| Identity | `GET /v1/trust` | Signed issuer and public endpoint information. |
| Identity | `GET /v1/workloads` | Published catalog; not a user authorization decision. |
| Identity | `POST /v1/register`, `POST /v1/renew` | Proof of key possession and current signed enrollment. |
| Identity | `POST /v1/publish` | Publisher-approved exact artifacts and rules. |
| Identity | `POST /v1/approve` | Verify a forwarded user approval request. |
| Identity | `GET /v1/status/<user>` | Signed current status/revision for service checks. |
| Identity | `POST /v1/revoke` | Operator-authorized user revocation. |
| Files | `POST /v1/upload` | Publisher-signed immutable artifact upload. |
| Files | `POST /v2/access` | Trusted orchestrator requests an expiring, artifact-scoped credential. |
| Files | `GET /artifacts/<sha256>.wasm` | Protected download using that credential when the managed file profile is configured. |
| Work orchestrator | `GET /v1/capabilities` | Execution-profile capabilities. |
| Work orchestrator | `GET /v1/workloads`, `POST /v1/approve` | Catalog and user-signed approval request relay. |
| Work orchestrator | `POST /v1/session` | User session for an enabled, compatible execution target. |
| Work orchestrator | `POST /v1/run` | Submit one signed job and await its acknowledged result. |
| Work orchestrator | `POST /v1/result` | Owner-authenticated lookup after a lost response. |
| Work orchestrator | `POST /v1/audit` | User-scoped signed records from collected audit history. |
| Execution | `POST /v1/enroll` | Compatibility enrollment route; preserves identity checks. |

The managed execution protocol uses `/v2/agent/challenge`, `/v2/agent/deploy`,
`/v2/agent/activate`, `/v2/agent/enroll`, `/v2/agent/status`, `/v2/agent/run` and
`/v2/agent/audit`. The work orchestrator drives these protected operations. They
are not an alternative unauthenticated user job-submission API. Earlier execution
`/v1/session` and `/v1/run` routes belong to other profiles and must not be used to
bypass the managed agent.

Signed API envelopes use domain-separated Ed25519 signatures over canonical JSON.
They bind destination, operation, subject, body, nonce and expiry. Job tickets
add the exact artifact hash/size, policy digest, job ID, worker audience, isolation
and broker epoch. Users cannot choose an arbitrary shell command or download URL.

The audit request contains `document`, optional `job_id`, `after` (default 0) and
`limit` (default 50, maximum 100). A valid response contains signed records and
`next_cursor`, filtered to the authenticated user and key. See [AUDIT.md](AUDIT.md)
for the signature, chain and recovery semantics.

## Keys and trust

| Key or document | Holder | Purpose |
|---|---|---|
| User private key | User's client | Sign enrollment requests and exact jobs. |
| User public key and signed grant | Client and authorized services/agent | Check identity, current revision and approved rights. |
| Identity private key | Identity service | Sign grants and status. |
| Publisher/operator private key | Authorized administrative account | Publish artifacts/rules and perform operator actions. |
| Orchestrator private key | Work orchestrator | Authorize deployment and control operations; certify agent identity. |
| Agent identity private key | Native runner inside verified execution VM | Sign instance proofs, committed results and audit records. |
| Scoped file credential | Orchestrator and trusted native execution path | Fetch only the approved artifact hashes before expiry. |
| TLS private key | Its service | Authenticate that HTTPS endpoint. |
| CA private key | Certificate administrator | Issue service certificates; never place it in a worker. |
| Public CA and issuer pin | Client and services | Bootstrap trusted service/issuer identities. |

Local routing credentials are software credentials, not TDX/SNP hardware proofs.
The agent certificate is issued by the work orchestrator following verification;
it is not directly signed by Intel or AMD. Signing a document does not encrypt it.

## Admission, evidence and limits

Current enrollment has a three-hour lifetime. The attestation policy selects the
channel lease within the supported maximum; file credentials and enrollment can
shorten a user session. Signed job tickets have a separate, shorter validity
window. The services check current user status; an unavailable authority blocks
new admissions. A permission revision replaces only the affected user's broker
after draining its jobs. Already admitted jobs are not retroactively canceled.

VM ownership and the active runtime slot prevent a second orchestrator deploying
another agent through the supported API. User workers have separate gVisor
sandboxes and compiled caches; fresh workload Stores enforce their access profiles
and budgets. Neither a fresh Store nor a TEE quote proves arbitrary result
correctness after a native worker compromise.

The managed profile implements hardware verification, signed agent receipts and
audit collection. `/health` may still report `attestation_verified: false`: it
does not attest a particular agent session. Use the verified session and result
proof for that claim. Platform detection alone is insufficient. The audited
without-agent profile has separate evidence semantics described in
[NATIVE_AUDIT_BENCHMARKS.md](NATIVE_AUDIT_BENCHMARKS.md).

Replay state and audit acknowledgements are durable. A request that times out may
already have executed; do not automatically retry it. A signed audit trail records
the trusted system's commitments, not continuous hardware inspection of its
memory or a general cryptographic proof of correct computation.

## Agent lifecycle APIs (portable architecture)

All management-facing requests below use the existing signed-request format,
management audience, subject `management`, and **the management service's own
signing key**. User and publisher keys are rejected. `execution_url` must match
a configured target. The CLI runs on the management server; keys are not copied
to Alice/Bob's computer.

| POST endpoint | Signed operation | Body |
|---|---|---|
| `/v2/agents/status` | `agent-status` | `execution_url` |
| `/v2/agents/undeploy` | `agent-undeploy` | `execution_url`, `drain_seconds` (integer 0–60) |
| `/v2/agents/deploy` | `agent-deploy` | `execution_url` |

Management owns a durable retirement ID. Repeating undeployment continues that
ID; it never reruns a workload. Success includes the exact agent identity, final
signed drain proof and collected audit checkpoint. `draining` is incomplete,
`retiring` means the checkpoint is collected but cleanup acknowledgement remains,
and `undeployed` confirms runtime exit and private runtime-file removal. Status
reports both management's durable target state and execution's state.

Execution accepts `/v2/agent/drain` only over the attested encrypted channel. It
checks the current agent instance and retirement ID. Owner-signed execution
controls `/v2/agent/lifecycle-status`, `/v2/agent/retire` and `/v2/agent/resume` use
the execution audience and matching `agent-<action>` operation. Retirement
requires the exact identity and collected checkpoint from that drain; resume
requires that retirement's ID and confirmed cleanup. Ownership remains reserved.

See [PORTABLE_AGENT.md](PORTABLE_AGENT.md#management-controlled-undeployment) for
operator commands, timeout semantics and failure handling.

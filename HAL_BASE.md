# Install the HAL base from the operator or work orchestrator

`fleet.py install-hal` prepares the native base on a fresh execution VM. Run it
from either the operator computer or the administrative account on the work
orchestrator. The machine running the command can download an approved source
archive and send it to the execution VM over SSH. It can also use its local
checkout or a previously downloaded archive.

Here, the **HAL base** means the native HAL implementations, Wasmtime-based
runner and brokers, execution network interface (HTTP), and worker environment.
They form part of the trusted computing base (TCB), together with the guest OS
and other trusted components. The command builds the native executables on the
execution VM, so a Mac operator does not supply Mac executables to Linux.

This is administrative provisioning. The work orchestrator's ordinary workload
API does not accept installation requests, source URLs or SSH keys from users.
The Wasm agent does not install its own native HAL.

## Prerequisites

- A fresh Debian/Ubuntu Linux execution VM with Python 3, systemd and enough
  disk space for the Rust build and Docker image. Hardware and guest support for
  the chosen TEE must already be provided by the platform.
- An SSH account on that VM with non-interactive sudo for provisioning.
- This repository and `requirements-signing.txt` installed on the machine
  running the command, as described in [README.md](README.md).
- An inventory in the existing [four-role format](examples/fleet-inventory.example.json).
  This command contacts **only its execution entry**. It does not need the other
  services to be running.
- The execution VM's verified SSH host key in the caller's `known_hosts`. The
  installer uses strict host-key checking. Load an encrypted SSH key into your
  SSH agent before running it.

For example, after checking the host fingerprint through your trusted
provisioning channel, establish SSH from the machine that will run the install:

```sh
ssh-add "$HOME/.ssh/hal-execution-bootstrap"

ssh -i "$HOME/.ssh/hal-execution-bootstrap" ubuntu@EXECUTION_IP true
```

Substitute the inventory's SSH user and execution address. The work orchestrator
can have its own administrative SSH key authorized on the VM. It does not need
the operator's publisher signing key or CA private key. The SSH private key stays
on the machine running the install; it is not included in the archive.

## Option 1: use the local checkout

Run the same command on the operator computer **or** work orchestrator:

```sh
.venv/bin/python fleet.py install-hal \
  --inventory state/fleet-inventory.json \
  --ssh-key "$HOME/.ssh/hal-execution-bootstrap" \
  --install-dependencies
```

This packages the current source, excluding private state, credentials and build
caches, and installs it at `~/hal-fleet/hal-on-demand` on the execution VM.
Use `--prefix another-directory` to change the remote parent directory. Relative
paths are relative to the SSH account's home directory.

## Option 2: download the base on the work orchestrator

First create the reviewed archive on a trusted source checkout:

```sh
.venv/bin/python fleet.py package --output hal-base-source.tar.gz
```

Publish that archive to your approved HTTPS release location and keep the SHA-256
printed by `package`. Supply that approved hash separately from the download;
accepting a new hash supplied by the same untrusted download would not establish
which code was approved. This repository does not assume a public release URL.

On the work orchestrator, set the release location and approved archive hash:

```sh
HalBaseUrl='https://YOUR_RELEASE_HOST/hal-base-source.tar.gz'
HalBaseSha256='REPLACE_WITH_APPROVED_64_CHARACTER_LOWERCASE_SHA256'

.venv/bin/python fleet.py install-hal \
  --inventory state/fleet-inventory.json \
  --ssh-key "$HOME/.ssh/hal-execution-bootstrap" \
  --source-url "$HalBaseUrl" \
  --source-sha256 "$HalBaseSha256" \
  --install-dependencies
```

The download happens on the work orchestrator. It checks HTTPS and the archive
hash before sending source to execution. The target checks the transferred hash
again before extraction. HTTPS-to-HTTP redirects, unsafe archive paths, links,
private state and incomplete source archives are rejected. The same download
option also works from the operator computer.

For a previously downloaded archive, replace `--source-url` with:

```sh
  --source-archive /path/to/hal-base-source.tar.gz
```

Keep `--source-sha256`. Archives must use the layout produced by `fleet.py package`;
arbitrary repository ZIPs or Git hosting archives are not interchangeable.

## What installation does

1. Checks the supplied source and the destination before building.
2. Transfers the source through SSH and verifies its hash on the target.
3. Creates the Python environment. With `--install-dependencies`, it also installs
   the OS packages, Rustup if missing, Docker and gVisor dependencies.
4. Uses the same pinned Rust toolchain and HAL build as `fleet.py deploy`, including
   the agent-interface compatibility checks.
5. Configures the approved gVisor profile, builds the worker image, and runs its
   startup and signed-job isolation tests using temporary test state.
6. Reports the source hash and build manifest. No application service is started.

Omitting `--install-dependencies` requires OS dependencies, Rustup, Docker and
gVisor to be present already. It still creates the Python environment, installs
Python requirements, installs the pinned Rust target/toolchain if needed, builds
the base and runs its checks. It is not an offline or read-only option.

The build produces both Wasm agent artifacts for compatibility tests. Building
them does **not** activate a managed agent or provision its credentials. The
isolation tests exercise synthetic jobs locally; they do not submit user jobs
through the deployed services or verify hardware evidence.

## Configure and attest afterwards

A successful install reports `hal_base_installed`, `agent_deployed: false` and
`attestation_verified: false`. Source integrity and successful tests are separate
from approving the VM's measured software and verifying hardware attestation.

Next, supply execution's own TLS certificate/key, the public CA, the pinned
identity-service fingerprint and the authorized work orchestrator's public key.
Use `fleet.py init`, `configure-agent` and `unit` as described in
[FLEET.md](FLEET.md) and [PORTABLE_AGENT.md](PORTABLE_AGENT.md). Configure the
orchestrator's approved attestation policy and verifier as well. Then run on the
work orchestrator:

```sh
.venv/bin/python fleet.py agent-deploy \
  --config state/fleet.json --execution-url https://EXECUTION_IP
```

That separate operation verifies fresh platform evidence before delivering the
managed agent and its private configuration. Installing this base does not
approve new measurements or change the configured attestation policy.

## Existing installations and failed attempts

The command refuses an existing `hal-fleet-execution.service`, a destination
containing `state/` or `tls/`, and an existing source directory it did not create.
Use the existing explicit maintenance/deploy procedure for configured machines;
do not remove their keys, ownership records or service state to bypass this check.
The original operator `fleet.py deploy` flow remains available.

If a build fails before configuration, keep the same destination and rerun after
fixing the reported cause. The command recognizes its own bootstrap directory,
retains build caches, and repeats all acceptance checks. It does not retry failed
commands automatically. A concurrent install is blocked by `.hal-base-install.lock`
in the remote prefix; an abrupt kill may leave that lock, so inspect the old
process before clearing a stale lock.

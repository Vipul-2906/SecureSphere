# SecureSphere

**SecureSphere is an eight-stage software supply-chain verification platform.**
It records evidence from source through runtime and applies policy gates before a
release can be admitted. A GitHub repository-assessment workspace is a separate
secondary feature; submitted repositories are scanned as bounded static
snapshots and are never executed by the release builder.

Current source version: **1.0.0**. Start with [repository assessment](#repository-assessment)
to scan a GitHub repository, or follow the full demo to see the eight-stage
verification pipeline.

## Live DuckDNS demo

1. Open the [SecureSphere public demo](https://securesphere.sopm-console.duckdns.org/demo/).
2. Choose **Log in with Google**. The consent screen may display **SOPM** because
   the staging OAuth client is registered in the same Google Cloud project.
3. Explore the fictional sample assessment. Filter and expand findings, review
   **Coverage & limitations**, or download the sample JSON.

The public demo is read-only. The staging worker is stopped. The
[private workspace](https://securesphere.sopm-console.duckdns.org/scan/)
requires an organization invitation to open saved reports. Use the [local setup](#repository-assessment)
to scan a repository yourself.

For self-hosting, see the [hosted assessment deployment guide](deployment/hosted/README.md).

## Quick start: full supply-chain demo

Requirements: Python 3.12+, Git, Docker Engine/Desktop in Linux-container mode,
Docker Compose, OpenSSL, outbound HTTPS to GitHub/OSV and enough local resources
for the pinned images and Kind cluster. A compatible Linux kernel is required
for Falco's sensor.

From the project root (the folder containing `compose.yaml`), create a harmless
local application fixture. It has a clean branch and an unreferenced commit
with a synthetic, non-live secret pattern:

```text
python scripts/prepare_demo_repo.py
```

Configure the full local profile to use it. Keep the same terminal open so the
variables reach the launcher and its Compose child processes.

PowerShell:

```powershell
$env:SECURESPHERE_SOURCE_PATH = (Resolve-Path ..\.securesphere-demo-app).Path
$env:SECURESPHERE_LOCKFILE_RELATIVE = 'backend/requirements.txt'
python scripts/preflight.py
python start.py --full --no-browser
python scripts/preflight.py
python deployment/local_stack.py run
```

Bash:

```bash
export SECURESPHERE_SOURCE_PATH="$(realpath ../.securesphere-demo-app)"
export SECURESPHERE_LOCKFILE_RELATIVE=backend/requirements.txt
python scripts/preflight.py
python start.py --full --no-browser
python scripts/preflight.py
python deployment/local_stack.py run
```

The first preflight can report that the dedicated Kind cluster is not provisioned;
the full startup creates it. Resolve any other failure before continuing. Initial
image downloads may take several minutes. The `run` command verifies the
operator-configured source checkout and deploys only if verification and exact
image-digest admission allow. Open `http://127.0.0.1:18000/dashboard/` and use
the separate `SECURESPHERE_REPORTING_TOKEN` from the private `.env` file.

The timed live presentation, safe trigger commands, offline REPLAY viewer and
backup video instructions are in the [demo runbook](docs/demo-runbook.md).

## The eight evidence stages

The six synchronous release verifiers produce:

1. **Source** — commit/working-tree identity, optional source-signature policy
   and Gitleaks history scan.
2. **Dependency** — supported pinned dependency inputs and OSV advisory matches.
3. **SBOM** — CycloneDX and SPDX output, lockfile binding and optional installed
   Python distribution metadata comparison.
4. **Build** — constrained builder output and build evidence.
5. **Signing** — offline Cosign artifact signature and in-toto provenance checks.
6. **Container** — final image scanning and exact OCI manifest digest evidence,
   with offline final-manifest signature verification requested by the full
   local launcher.

Two later stages complete the lifecycle:

7. **Deployment** — policy checks the exact image digest against finalized
   evidence; the Kubernetes admission webhook independently checks each Pod.
8. **Runtime** — authenticated Falco events are correlated with the live Pod and
   image digest. An accepted event withdraws trust for that digest, so later
   admission is denied. Existing workloads are not automatically stopped.

OPA/Rego gates fail closed when required evidence is missing, failed, ambiguous
or unavailable. A passing run is not deployment authorization by itself. See
the [architecture](docs/architecture.md) for the data and policy flow.

## Local isolation

The launcher uses Compose project **`securesphere-integration`** with no global
API container name. The API publishes to `127.0.0.1:18000`; Prometheus uses
`19090`, Grafana `13000`. Its database, network and volumes belong to that
project. The local Kind cluster is `securesphere-integration`, with a dedicated
registry on loopback port `15010`. Private state defaults to
`../.securesphere-integration`.

The previously running Compose project `securesphere`, its API on port `8000`,
database, volumes and existing clusters are separate. Discovery checks exact
Compose project/service labels and cluster ownership. Never copy legacy state
into this integration or remove an unknown resource to clear a name/port
collision. See the [isolation correction](docs/isolation-fix.md).

Useful local commands:

| Command | Use |
| --- | --- |
| `python scripts/preflight.py` | Read-only check of host, network, pins, configuration, ports and integration cluster identity |
| `python deployment/local_stack.py run` | Verify the configured source; deploy only after an allow |
| `python deployment/local_stack.py status` | Read current reporting summary |
| `python deployment/local_stack.py doctor` | Check API, runner and assessment readiness |
| `python deployment/local_stack.py exercise-runtime` | Generate a harmless shell event and check trust withdrawal/subsequent admission |
| `python scripts/runtime_rule_demo.py root-uid` | Attempt a harmless prohibited UID transition in the verified hardened Pod |
| `python scripts/demo_artifact_tamper.py` | Reverify a byte-mutated copy of the latest signed artifact; the original stays unchanged |
| `python scripts/demo_digest_mismatch.py` | Submit a changed digest as a read-only admission dry-run |
| `python scripts/demo_immutability.py` | Verify the finalized-decision `UPDATE` trigger rejects a rolled-back attempt |
| `python scripts/export_replay.py --output replay-securesphere.json` | Export actual persisted eight-stage reporting evidence for offline REPLAY |
| `python deployment/local_stack.py stop` | Stop this integration's owned services/cluster; preserve evidence and state |

Helpers that accept optional paths document them in `--help`. Do not run generic
`docker compose down`, volume cleanup or `kind delete cluster` commands as a
SecureSphere reset; they may target unrelated installations.

## Repository assessment

Install Git, Python 3.12 or later, and Docker with Compose. Start Docker in
Linux-container mode, then clone and launch SecureSphere.

```text
git clone https://github.com/Vipul-2906/SecureSphere.git
cd SecureSphere
python start.py
```

The launcher creates a private `.env` on first run and opens
`http://127.0.0.1:18000/scan/`. Enter the value of `SECURESPHERE_API_KEY` from
that file. Submit an HTTPS `github.com/owner/repository` URL and, optionally, a
branch, tag or commit. A blank ref uses the default branch. Review the coverage
alongside the findings, especially when a check is marked partial. Use one local
profile at a time. Starting the assessment profile reconfigures the integration
services used by the full demo.

Public repositories need no GitHub credential. To assess private repositories,
set `SECURESPHERE_GITHUB_TOKEN_FILE` to a private token file before starting.
The launcher passes it only to the assessment runner; it is not placed in the
browser or target source container.

| Check | Coverage |
| --- | --- |
| Secrets | Gitleaks 8.30.1 with platform-controlled rules |
| Dependencies | OSV-Scanner 2.7.1 on supported manifests/lockfiles |
| SBOM | Syft 1.57.1 CycloneDX inventory of the static source snapshot |
| Infrastructure | Trivy 0.77.0 checks supported Docker, Kubernetes, CloudFormation, Azure ARM and Terraform plan inputs |
| Targeted code checks | Selected Python, JavaScript/TypeScript and Java patterns; findings need human review |

Assessments do not execute repository code, install dependencies, run workflows,
build Dockerfiles or certify full history. Supported inputs and resource bounds
are documented with the assessment implementation. A no-findings result covers
only the checks and inputs recorded for that commit. It is not deployment
approval, proof of exploitability or a general SAST/penetration test.

## Evaluation and current status

The reproducible comparison uses small controlled repositories with seeded
problems and a plain pipeline without a security verifier. The measured results,
raw records, charts, methodology and limits are in
[`evaluation/results.md`](evaluation/results.md). This is a controlled prototype
comparison, not a representative precision/recall study or a comparison with a
fully secured commercial CI setup.

On **8 December 2026**, the complete backend suite passed **781 tests with zero
failures, errors or skips** against a disposable PostgreSQL database, with the
configured OPA and Cosign binaries. The final raw output is in
[`docs/evaluation/raw/tests/after-final-phase-5/`](https://github.com/Vipul-2906/SecureSphere/tree/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/tests/after-final-phase-5).
The final host preflight passed **13/13** checks. A clean six-stage release was
allowed and deployed with an observed image digest matching the approved
digest. The source stage warned that the local demo commit was unsigned
(signatures were not required), with zero source findings. The seeded-secret
commit was denied at source; a copied tampered build artifact was rejected by
the real signing verifier; a different digest was denied at admission; and a
live Falco event withdrew image trust and caused
subsequent admission denial. The database immutability check rejected and
rolled back an attempted finalized-decision update. A whitelisted eight-stage
REPLAY export was created and validated.

This rehearsal used only the dedicated `securesphere-integration` Compose
project, registry and Kind cluster. The existing `securesphere` API, database,
volumes and containers were observed running separately and were not targeted.
The live runtime response reports `sensor_coverage: not_assessed`: this event
demonstrates a correlated rule response, not continuous sensor coverage or
absence-of-alert assurance. See [Final status](FINAL_STATUS.md) for evidence
paths and the remaining product limitations.

The release workflow runs Gitleaks against the candidate commit and its complete
ancestry. The [evaluation archive](https://github.com/Vipul-2906/SecureSphere/tree/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw)
holds the rehearsal records and native scanner output at their original revision.
The live eight-stage walkthrough uses the controlled application in the demo runbook.

## Documentation

- [Architecture and gates](docs/architecture.md)
- [Limitations and trust boundaries](docs/limitations.md)
- [Implementation reference](docs/implementation-reference.md)
- [Differences from the project report](docs/deviations.md)
- [Demo runbook](docs/demo-runbook.md)
- [Glossary](docs/glossary.md)
- [Runtime rule triggers](docs/runtime-rule-demo.md)
- [Isolation correction](docs/isolation-fix.md)

SecureSphere demonstrates a bounded local security workflow. It does not prove
that every GitHub repository is safe or claim production readiness.

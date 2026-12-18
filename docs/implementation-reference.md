# SecureSphere 1.0.0 implementation reference

This page describes the current source tree. See the [limitations](limitations.md)
for deployment and assurance boundaries.

## Product layout

SecureSphere has two distinct workflows:

1. The trusted local release path verifies one operator-configured Git checkout,
   builds/signs/scans a release, and optionally admits it to a local Kind cluster.
2. The repository-assessment workspace analyzes a bounded GitHub snapshot. It
   never executes its code or sends that submitted repository to the trusted
   release builder.

The eight recorded lifecycle categories are the six synchronous verification
stages followed by deployment admission and asynchronous runtime evidence:

| Category | Implementation | Evidence boundary |
| --- | --- | --- |
| `source` | `backend/app/services/source_verifier.py` | Commit identity, working-tree state, signature policy and Gitleaks history result; a signed commit is optional unless configured. |
| `dependency` | `backend/app/services/dependency_verifier.py` | Supported pinned manifests/lockfiles and OSV advisories; no malicious-package analysis. |
| `sbom` | `backend/app/services/sbom_verifier.py` | Syft CycloneDX and SPDX output, lockfile binding, plus optional installed Python distribution metadata comparison. |
| `build` | `backend/app/services/build_verifier.py` | Isolated builder produces declared release artifacts and build evidence. |
| `signing` | `backend/app/services/signing_verifier.py` | Cosign offline-key artifact signatures and in-toto provenance, bound to run, commit, builder and artifact digest. |
| `container` | `backend/app/services/container_verifier.py` | Final image assembly, Trivy severity policy, exact OCI manifest identity and optional detached manifest signature. |
| `deployment` | `backend/app/services/deployment_verifier.py`, `backend/app/admission.py` | Exact immutable image digest and finalized upstream allows; the Kubernetes admission webhook independently checks each Pod request. |
| `runtime` | `backend/app/services/runtime_verifier.py`, `backend/app/runtime.py` | Authenticated, fresh Falco event correlated with observed Pod UID, container and digest; accepted events deny future admission of that digest. |

`backend/app/services/pipeline_service.py` sequences the first six categories
and calls the OPA/Rego policy evaluator at stage boundaries. Missing, failed or
ambiguous evidence cannot turn into an allow. Deployment is a separate gate;
runtime evidence arrives after a workload exists. A runtime denial does not
automatically terminate an already-running Pod.

## Evidence and reporting

The SQLAlchemy schema and migrations are under `backend/app/db/` and
`backend/migrations/`. `pipeline_runs`, `evidence_records`, `policy_decisions`,
their evidence links, and `audit_events` form the evidence store. PostgreSQL
triggers protect finalized decisions and append-only evidence/audit rows.

The React reporting console is under `backend/app/dashboard/`; authenticated
read-only routes are in `backend/app/reporting.py`. A reporting token can read
evidence but cannot submit verification work. Reporting is observational: it
does not grant deployment approval or prove continuous sensor coverage.

## Tool versions and policy settings

The image pins tools in `Dockerfile`; downloads are checked against upstream
checksums before installation:

| Tool | Pin | Use |
| --- | --- | --- |
| Gitleaks | 8.30.1 | Source history secret scan |
| OSV-Scanner | 2.7.1 | Supported dependency advisory scan |
| Syft | 1.57.1 | CycloneDX and SPDX SBOM generation |
| Cosign | 3.1.6 | Offline artifact and optional final OCI manifest signatures |
| Trivy | 0.77.0 | Final image and assessment configuration checks |
| OPA | 1.23.0 | Rego verification/deployment decisions |

`SECURESPHERE_CONTAINER_MIN_SEVERITY` defaults to `HIGH`; HIGH and CRITICAL
image findings block under the configured full profile. Unknown dependency
severity is treated as blocking. OPA enablement, source signature requirement,
deployment namespaces and verification inputs are operator configuration; the
launcher supplies security-critical values for the full local profile.

The source-artifact signing trust is an operator-controlled offline key. The
trusted launcher also requests an offline Cosign signature for the final OCI
manifest. Verification uses the configured public key and binds the exact
manifest subject/config digest. This is not keyless signing and does not verify
transparency-log inclusion. See [limitations](limitations.md).

## Local deployment boundaries

`deployment/local_stack.py` owns Compose project `securesphere-integration` and
selects services by Compose project/service identity. The API publishes only to
`127.0.0.1:18000`; Prometheus uses `19090`, Grafana `13000`. `compose.yaml`
defines the integration-owned database volume and network. There is no fixed
global API `container_name`.

`deployment/local_cluster.py` provisions the separately named Kind cluster
`securesphere-integration` and loopback registry `securesphere-integration-registry`
on port `15010`. It validates resource labels and uses the integration database
network. Default private state is `../.securesphere-integration`, outside the
checkout. Foreign or legacy state is refused, never migrated implicitly.

The existing Compose project `securesphere`, its API on port `8000`, database,
volumes and other clusters are outside this integration's target identities.
Do not point `--state-directory` at old state or manually remove resources to
resolve an ownership conflict. See [the isolation correction](isolation-fix.md).

## Commands

Run from the project root, containing `compose.yaml`:

```text
python scripts/prepare_demo_repo.py
python scripts/preflight.py
python start.py --full --no-browser
python scripts/preflight.py
python deployment/local_stack.py run
python deployment/local_stack.py status
python deployment/local_stack.py doctor
```

`prepare_demo_repo.py` creates a safe local fixture outside the checkout.
Configure `SECURESPHERE_SOURCE_PATH` and
`SECURESPHERE_LOCKFILE_RELATIVE=backend/requirements.txt` in the shell before
startup so the fixture lock matches its runtime inventory.
The full startup needs Docker Linux containers, Python 3.12+, network access,
and a host/kernel compatible with the pinned Kind/Falco requirements.

Other current demo helpers:

| Command | Effect |
| --- | --- |
| `python scripts/demo_digest_mismatch.py` | Read-only admission dry-run with a changed digest; no workload is created. |
| `python scripts/runtime_rule_demo.py root-uid` | Harmless event attempt in the verified hardened Pod; inspect persisted evidence to establish detection. Choices are `sensitive-write`, `token-read`, `tcp-connect`, `root-uid`. |
| `python deployment/local_stack.py exercise-runtime` | Generates a harmless shell event, waits for correlated trust withdrawal, then checks later admission. |
| `python scripts/demo_immutability.py` | Attempts an `UPDATE` inside a rolled-back transaction and requires the finalized-decision trigger to reject it. |
| `python scripts/export_replay.py --output replay-securesphere.json` | Exports a completed real eight-stage run to a redacted, read-only REPLAY bundle. |
| `python evaluation/run_experiments.py --runs 5` | Runs the controlled comparison after `python evaluation/provision.py`. |

The full 10–12 minute sequence and offline viewer are in the
[demo runbook](demo-runbook.md). Replay data must come from a real completed run;
no sample bundle is included.

## Tests and database checks

The backend suite is `backend/tests`. Unit tests can be invoked from the project
root with:

```text
python -m pip install -r backend/requirements-dev.txt
python -m pytest backend/tests -q
```

PostgreSQL/OPA/Cosign integration cases require a disposable migrated database
and the configured real binaries. Never aim tests at the operational evidence
database. The final local rehearsal recorded **781 passing tests** using a
disposable migrated PostgreSQL database and configured OPA and Cosign binaries.
See the [final test log](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/tests/after-final-phase-5/pytest.log).

The read-only demo preflight is `scripts/preflight.py`. The final rehearsal
passed **13 of 13 checks** and used the dedicated Kind cluster. See the
[preflight output](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/phase3/preflight-final.txt) and
[live rehearsal record](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/phases/phase-3-live-rehearsal.json).

## Research evaluation

`evaluation/results.md`, `evaluation/results.csv` and the plots report the
controlled five-repeat seeded-input comparison. The small synthetic cohort
demonstrates boundary behavior and measured prototype overhead; it is not a
precision/recall study or a comparison against a fully configured commercial
security pipeline. Read the methodology and limits in
`docs/evaluation/experiment-design.md` and `evaluation/results.md` before
quoting its figures.

# Reproduce the controlled evaluation

This directory compares a deliberately plain checkout/install/test/build path
with the same controlled inputs through SecureSphere's existing verification
services and policy gates. It is a prototype experiment, not a claim that
conventional CI/CD products cannot be configured securely.

Read the [comparison protocol](../docs/evaluation/experiment-design.md) and
[fixture definitions](fixtures/manifest.json) before interpreting the results.
Fixture expectations are experimental inputs, not measured detections. Only
actual completed commands, native findings and saved gate decisions count as
observations.

## Prerequisites

- Python **3.12**, Docker CLI and a running **Linux-container** Docker daemon.
  Docker Desktop on Windows must have its Linux engine running. The host account
  must be allowed to use Docker. The evaluation uses Docker directly; it does
  not start the application's Compose project.
- Internet access for initial image/tool/package/database provisioning and for
  the real OSV dependency queries during collection. The offline wheelhouse and
  read-only Trivy cache do not make the whole comparison offline.
- A checkout of this project and sufficient storage for separate fixture Git
  repositories, signed wheels and exported image archives. Do not point the
  evaluation at an operational database or an existing stack's private state.
- The pinned plotting dependency in [requirements.txt](requirements.txt) for
  the final chart command. The host provisioning/collection scripts otherwise
  use Python's standard library; the provisioned controller contains the backend
  dependencies and tools.

The recorded tool versions below came from executed commands, not release-name
assumptions. See the [frozen tool-version output](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/provisioning/frozen-20261207T145524016030Z/04-actual-frozen-tool-versions.stdout.txt)
and [PostgreSQL version output](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/provisioning/frozen-20261207T145524016030Z/03-postgres-version.stdout.txt).
The [host Python output](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/environment/python.json) records
the host interpreter separately from the controller interpreter.

| Recorded component | Executed version |
| --- | --- |
| Host Python | 3.12.14 |
| Controller Python | 3.12.16 |
| Gitleaks | 8.30.1 |
| OSV-Scanner | 2.7.1 |
| Syft | 1.57.1 |
| Cosign | 3.1.6 |
| Trivy | 0.77.0 |
| OPA | 1.23.0 |
| Controller Docker CLI | 29.10.1 |
| Evaluation PostgreSQL | 16.15 |

The recorded host is Windows with Docker Desktop; the tools execute in Linux
containers. The Linux commands below describe the supported command shape, not
an additional claim that this experiment was executed on a native Linux host.

## Commands from the project root

Use a separate plotting environment. These commands work with the executable
paths shown for each shell; no activation or shell-specific environment-variable
syntax is required.

### Windows PowerShell

```powershell
python -m venv ../.securesphere-evaluation-venv
../.securesphere-evaluation-venv/Scripts/python.exe -m pip install -r evaluation/requirements.txt
../.securesphere-evaluation-venv/Scripts/python.exe evaluation/provision.py --state ../.securesphere-evaluation
../.securesphere-evaluation-venv/Scripts/python.exe evaluation/run_experiments.py --state ../.securesphere-evaluation --runs 5
../.securesphere-evaluation-venv/Scripts/python.exe evaluation/analyze_results.py
../.securesphere-evaluation-venv/Scripts/python.exe evaluation/plot_results.py
```

### Linux shell

```sh
python3.12 -m venv ../.securesphere-evaluation-venv
../.securesphere-evaluation-venv/bin/python -m pip install -r evaluation/requirements.txt
../.securesphere-evaluation-venv/bin/python evaluation/provision.py --state ../.securesphere-evaluation
../.securesphere-evaluation-venv/bin/python evaluation/run_experiments.py --state ../.securesphere-evaluation --runs 5
../.securesphere-evaluation-venv/bin/python evaluation/analyze_results.py
../.securesphere-evaluation-venv/bin/python evaluation/plot_results.py
```

Collection generates a new experiment identifier automatically. Preserve the
identifier printed by the launcher and do not run another collector against the
same private state while it is active. A shorter diagnostic requires explicit
labelling, for example:

```text
python evaluation/run_experiments.py --state ../.securesphere-evaluation --scenario clean --runs 1 --smoke
```

That diagnostic writes `smoke-*` summary files and is not the requested repeated
evaluation. The normal runner refuses fewer than five repetitions without the
explicit diagnostic flag. Diagnostic observations must not be silently merged
with a final cohort.

## What provisioning creates

`provision.py` checks resource ownership before using an existing named resource.
It provisions only the following evaluation namespace:

| Resource | Evaluation identity |
| --- | --- |
| Docker network | `securesphere-evaluation` |
| Disposable database container | `securesphere-evaluation-db` |
| Ownership labels | `securesphere.evaluation=true` and `securesphere.evaluation.owner=securesphere-evaluation` |
| Tool/build/runtime image tags | `securesphere-evaluation-*` |
| Default private state | `../.securesphere-evaluation` |
| Raw provisioning records | `docs/evaluation/raw/provisioning/` |

The database is disposable and uses temporary container storage. Retaining the
private directory does not make that database durable after its container/data
storage is removed. Provisioning refuses an existing evaluation database without
matching private credentials instead of resetting its password or adopting it.
Do not remove the database while collecting or auditing results.

The private state holds `config.json`, `controller.env`, database credentials,
the offline wheelhouses, the Trivy database, signing keys, materialized fixture
repositories and generated artifacts. Never commit or display private keys,
database URLs, passwords or environment-file contents. Non-secret immutable
image identities, public-key identity, database identity and package hashes are
recorded in raw provenance.

The existing `securesphere` and `securesphere-integration` application stacks,
their databases and their private state are not evaluation inputs. Do not copy
their settings, keys, caches or evidence into the evaluation to replace a failed
run. No Kind cluster, application deployment or Falco sensor is needed by this
comparison.

## Inputs and actual verification scope

The common trusted workload in [build_profile.py](build_profile.py) performs an
offline dependency installation, application unit test and wheel build for both
methods. The same fixture commit, workload and provisioned runtime input are
used within each pair. Materialization commits generated fixture files to their
own synthetic Git repositories outside the platform checkout; the non-live
credential pattern is not a real credential.

The plain baseline actually runs checkout/install/test/build and assembles the
candidate image. It has no secret, vulnerability, SBOM, signature, image-policy
or admission verifier. An ordinary command failure is an operational failure,
not evidence that this baseline detected a vulnerability.

The SecureSphere path calls the existing source, dependency, SBOM, isolated-build,
artifact-signing and container verifiers and their normal OPA gates. It also
uses the genuine database-backed admission-policy function against finalized
release evidence. The digest-mismatch scenario changes the requested digest;
it does not rewrite approved evidence. This demonstrates admission-policy
evaluation, not a Kubernetes webhook request, Pod admission or runtime event.
The eight-stage platform's live Kubernetes/Falco demonstration is a separate
exercise and is not counted as a measured stage in this comparison.

The unpinned-requirements case is rejected by native immutable-input validation
before OPA is reached. Its result is `input_rejected`, not an invented OPA reason.
The artifact-tamper wrapper changes actual wheel bytes after real signing, then
calls the real signature verifier again. Fault injection and timing wrappers
never substitute a successful scanner result or bypass a policy gate.
The recorded append changes artifact length, so native size binding rejects the
altered artifact before a bad-signature cryptographic CLI check is reached.

The dependency fixture uses Jinja2 **3.1.2**. Its saved
[OSV response](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/provisioning/jinja2-3.1.2-osv-response.json)
grounds the known-advisory input. The image-only fixture instead adds actual
Django **2.2** wheel contents to the otherwise-clean runtime; the
[native Trivy precheck](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/provisioning/runtime-scan-20261207T145202660262Z/summary.json)
and linked complete reports establish the required blocking severity. One
seeded component can have multiple advisory findings. Earlier Jinja2 image
prechecks did not meet the HIGH/CRITICAL requirement and remain saved as rejected
setup attempts; they are not counted as successful image detections.

## Timed collection and frozen inputs

Provisioning is a **cold setup step outside the measured repetitions**. It can
download tools, images, wheels and a vulnerability database, build trusted
profiles and create a fresh evaluation signing identity. Its own command
durations are saved, but they are not silently added to warm per-trial overhead.

The repeated comparison uses pre-provisioned immutable image IDs, an offline
dependency wheelhouse and the same read-only Trivy database snapshot. Do not
rerun provisioning, rebuild those images or refresh the cache during collection.
If the database becomes stale, stop and preserve the attempt, provision fresh
inputs, record a new snapshot and collect a new cohort; do not relax freshness
or silently replace a database within an active experiment.

The recorded [frozen input manifest](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/provisioning/frozen-20261207T145524016030Z/freeze-manifest.json)
links exact image IDs, configuration/database hashes, public-key identity and
the native seed check. A new reproduction must record its own identities; it
must not claim to have recreated identical timings merely because versions match.

Actual trial totals include container startup, source/artifact/image transport,
native checks, policy calls, persistence and raw-output instrumentation. OSV
network latency and host scheduling remain part of observed timings. Method
order is interleaved across repetitions but is not a randomized benchmark.
Early denial skips later work. Unexecuted stages do not acquire zero-duration
observations, and a shorter blocked path is not a faster successful release.

## Audit the published cohort

The [published evidence archive](https://github.com/Vipul-2906/SecureSphere/tree/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw) preserves the raw
records at the revision used to publish the evaluation. From the repository root,
fetch that revision and open it in a separate worktree.

```text
git fetch origin refs/tags/evaluation-evidence-2026-12-18
git worktree add --detach ../SecureSphere-evidence FETCH_HEAD
python evaluation/analyze_results.py --raw-root ../SecureSphere-evidence/docs/evaluation/raw
```

Pass the same `--raw-root` to `evaluation/plot_results.py` to regenerate its
charts. New experiments write their records under the local `docs/evaluation/raw/`
directory.

## Outputs, audit and cohort selection

After collection, inspect the experiment identifier in
`docs/evaluation/raw/latest.json`, the copied CSV and the launch output before
running analysis. A nonzero collector exit or missing new identifier must not be
followed by presenting an older copied result as the new experiment. A completed
collector can still contain `not_run` or operational-error observations: inspect
the records, not only the process exit code.

| Output | Meaning |
| --- | --- |
| `evaluation/results.csv` | Per-trial identity, detection, stage, decision, reason and measured total |
| `evaluation/stage_timings.csv` | Actual stage-call durations; nested profile rows are labelled |
| `evaluation/results.md` | Generated detection/latency tables and limitations |
| `evaluation/paired_overhead.csv` | Audited elapsed differences between matching baseline/gated pairs |
| `evaluation/stage_statistics.csv` | Per-scenario/method/stage mean, minimum, maximum and sample standard deviation |
| `evaluation/charts/` | Detection-comparison and per-stage-overhead PNG/SVG charts |
| `docs/evaluation/raw/<experiment-id>/` | Actual commands, native reports, evidence, records and analysis/plot provenance |

`analyze_results.py` checks CSV/raw-record identity, repeated observations,
matching fixture commits and the declared seeded package or rejection signal.
`plot_results.py` derives its data from the audited CSV files and records input
hashes and plotting-runtime provenance. It refuses to pool different experiment
identifiers silently. Missing/unassessable results are not converted into clean
or successful detections.

All failed, interrupted and diagnostic cohorts remain in raw storage. Diagnostic
runs and superseded full-cohort attempts with known instrumentation or operational
errors are excluded from the accepted final comparison. Do not select successful
rows from separate attempts and present the mixture as one repeated cohort. Only
the explicitly selected, audited cohort behind the published `results.csv` and
its provenance is the final comparison.

The accepted V2 measurements retain their original raw observations. An audited
classification-only view corrects artifact-integrity labels using native
`artifact_size_mismatch` evidence and the signing-gate denial; original records,
timings and identities are unchanged. Its correction manifest identifies each
unchanged original. Later artifact diagnostics are supplemental measurements
and are not pooled into that comparison. See
[data provenance](../docs/evaluation/data-provenance.md).

If a capability is still unavailable in that selected cohort, retain its real
failure and label the affected observation **not run in this environment**. It
remains in the raw records and is excluded from assessable detection/latency
denominators, not silently erased. Rerun the exact provisioning/collection
commands above on the demo laptop rather than supplying synthetic outcomes.

This small controlled input set does not establish population precision/recall,
prove exploitability, validate all CI platforms or certify application security.
Source-signature and inventory coverage warnings retain their existing meaning.
The comparison does not establish hosted workflow identity, transparency-log
inclusion, independent inventory parity, production access control or continuous
runtime sensor coverage.

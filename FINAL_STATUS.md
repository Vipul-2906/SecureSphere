# SecureSphere final status

**Recorded:** 8 December 2026
**Project version:** 1.0.0
**Status:** local demonstration flow verified in the December 8 rehearsal.

## Verified in the final rehearsal

- The full backend suite passed **781 tests**, with zero failures, errors, or skips, against a uniquely named disposable PostgreSQL database. The helper ran migrations and schema checks and removed only the container it created. Raw output: `docs/evaluation/raw/tests/after-final-phase-5/`.
- Read-only preflight passed **13/13** checks: `docs/evaluation/raw/phase3/preflight-final.txt`.
- A clean local fixture completed source, dependency, SBOM, build, signing, and image checks with policy `allow`; the immutable image digest matched the deployed Pod image ID. Source status was `warn` with zero findings because the local commit was unsigned and signatures were not required. Evidence: `docs/evaluation/raw/phase3/live-demo-clean-rerun.txt`.
- The seeded synthetic-secret commit was denied at source with one finding: `docs/evaluation/raw/phase3/live-demo-secret-denial.txt`.
- The real signing verifier rejected a byte-mutated **copy** of the signed artifact (`artifact_size_mismatch`) and confirmed the original was unchanged: `docs/evaluation/raw/phase3/live-demo-artifact-tamper.txt`.
- Admission denied a one-character digest substitution in read-only dry-run mode: `docs/evaluation/raw/phase3/live-demo-digest-mismatch.txt`.
- A prohibited root-UID transition in the verified hardened Pod produced authenticated runtime evidence, withdrew image trust, and caused subsequent admission to be denied: `docs/evaluation/raw/phase3/live-demo-runtime-trigger.txt` and `live-demo-runtime-response.txt`.
- The integration database rejected and rolled back an attempted update of a finalized policy decision: `docs/evaluation/raw/phase3/live-demo-immutability.txt`.
- The exporter produced a read-only **eight-stage REPLAY** bundle under the private integration state directory. It contains reporting summaries, timestamps, and event names, not credentials or full finding payloads: `docs/evaluation/raw/phase3/live-demo-replay-export.txt`.

## Isolation

The rehearsal used Compose project `securesphere-integration`, its own API on port 18000, database, volumes, runner, registry, and Kind nodes. The existing Compose project `securesphere` remained running separately: its API and database were healthy and its project volumes remained present. No existing `securesphere` container, database, volume, or cluster was targeted.

## Remaining limits

- The runtime response reports `sensor_coverage: not_assessed`. The demonstrated event proves one correlated rule response, not continuous sensor coverage or that the sensor would detect every relevant behavior.
- The source scenario uses a harmless local demo fixture and synthetic secret; it is not a representative benchmark of arbitrary GitHub repositories.
- The platform is a local prototype. It does not provide production PKI, multi-operator authorization, verified workflow identity, or a transparency log. A clean result applies only to the recorded commit, inputs, and tools.
- The assessment feature scans bounded static repository snapshots; it does not execute submitted code or certify a repository as secure.

## Reproduction

Follow [README.md](README.md) for setup and [docs/demo-runbook.md](docs/demo-runbook.md) for the timed flow. Keep the private `.env` and credentials off-screen. Do not use generic Compose or Kind cleanup commands; the runbook identifies only the dedicated integration resources.

## GitHub publication

Project distribution is through [Vipul-2906/SecureSphere](https://github.com/Vipul-2906/SecureSphere).
Use the [repository assessment quick start](README.md#repository-assessment) to
run a local scan. For a hosted assessment workspace, follow the [deployment runbook](deployment/hosted/README.md)
and complete its staging acceptance checks before inviting users.

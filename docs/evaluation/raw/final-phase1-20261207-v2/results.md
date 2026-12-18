# SecureSphere conventional-CI comparison

Results below are calculated only from the saved actual trial records.

## Detection observations

| Scenario | Plain pipeline detected / assessable | SecureSphere detected / assessable | SecureSphere boundary and actual reasons | Not assessable |
| --- | --- | --- | --- | --- |
| committed_secret | 0 / 5 | 5 / 5 | source; artifact_signatures_not_verified; failed_stage:build; failed_stage:container; failed_stage:signing; failed_stage:source; image_artifact_binding_missing; invalid_container_counts; missing_evidence:dependency; missing_evidence:sbom | 0 |
| vulnerable_dependency | 0 / 5 | 5 / 5 | dependency; artifact_signatures_not_verified; failed_stage:build; failed_stage:container; failed_stage:dependency; failed_stage:signing; image_artifact_binding_missing; invalid_container_counts; missing_evidence:sbom | 0 |
| unpinned_requirements | 0 / 5 | 5 / 5 | input_validation; PipelineExecutionError; SBOMVerificationError | 0 |
| tampered_artifact | 0 / 5 | 0 / 0 | artifact_signatures_not_verified; failed_stage:container; failed_stage:signing; image_artifact_binding_missing; invalid_container_counts | 5 |
| vulnerable_image | 0 / 5 | 5 / 5 | container; container_severity:CRITICAL; container_severity:HIGH; failed_stage:container | 0 |
| digest_mismatch | 0 / 5 | 5 / 5 | deployment; deployment_authority_missing; failed_stage:deployment; image_digest_not_approved | 0 |
| clean | 0 / 5 | 0 / 5 | No seeded security issue reported | 0 |

A detector count is not a count of CVEs. `Not assessable` includes operational errors and explicitly unrun scenarios; those observations are never counted as either successful detection or a clean result.

## Latency

| Scenario | Method | n | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| committed_secret | baseline | 5 | 9.437898 | 8.806048 | 10.204110 | 0.538331 |
| committed_secret | securesphere | 5 | 5.994762 | 5.375234 | 6.515914 | 0.452064 |
| vulnerable_dependency | baseline | 5 | 9.516838 | 8.016641 | 13.657236 | 2.335039 |
| vulnerable_dependency | securesphere | 5 | 8.068636 | 7.062397 | 10.642129 | 1.465030 |
| unpinned_requirements | baseline | 5 | 8.604775 | 7.855139 | 8.995326 | 0.439500 |
| unpinned_requirements | securesphere | 5 | 0.699750 | 0.677298 | 0.753606 | 0.031556 |
| tampered_artifact | baseline | 5 | 8.905713 | 7.904704 | 10.102850 | 0.795135 |
| tampered_artifact | securesphere | 0 | not run / not assessable | - | - | - |
| vulnerable_image | baseline | 5 | 8.529026 | 8.278602 | 8.814216 | 0.243524 |
| vulnerable_image | securesphere | 5 | 113.955115 | 105.937760 | 123.011397 | 7.493129 |
| digest_mismatch | baseline | 5 | 9.061395 | 8.449095 | 9.488452 | 0.398984 |
| digest_mismatch | securesphere | 5 | 103.313217 | 92.652736 | 132.424688 | 16.460877 |
| clean | baseline | 5 | 12.659838 | 11.818774 | 13.373264 | 0.608635 |
| clean | securesphere | 5 | 157.338720 | 112.787073 | 182.985441 | 26.453646 |

### Per-stage observations

| Method | Stage | n calls | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| baseline | build_profile | 35 | 2.597464 | 2.164342 | 3.531509 | 0.350597 |
| baseline | checkout | 35 | 4.053825 | 2.549251 | 8.072926 | 1.192388 |
| baseline | cleanup | 35 | 0.408834 | 0.337021 | 0.747194 | 0.087122 |
| baseline | container_build | 35 | 1.509056 | 1.240864 | 2.017413 | 0.228327 |
| baseline | profile_detail:build | 35 | 0.850360 | 0.723019 | 1.242164 | 0.123771 |
| baseline | profile_detail:install | 35 | 0.831712 | 0.657195 | 1.243404 | 0.148383 |
| baseline | profile_detail:test | 35 | 0.126778 | 0.102334 | 0.216719 | 0.027328 |
| securesphere | build | 15 | 3.786473 | 3.103925 | 4.890664 | 0.607469 |
| securesphere | container | 15 | 104.572022 | 76.071740 | 154.883194 | 26.085298 |
| securesphere | dependency | 20 | 1.896872 | 1.274218 | 5.087027 | 0.840228 |
| securesphere | deployment | 10 | 0.392507 | 0.274399 | 0.571069 | 0.108644 |
| securesphere | input_validation | 100 | 1.024047 | 0.498905 | 4.080190 | 0.425584 |
| securesphere | policy | 135 | 0.165938 | 0.089741 | 1.359702 | 0.113538 |
| securesphere | sbom | 15 | 1.953860 | 1.602781 | 2.893436 | 0.356139 |
| securesphere | signing | 15 | 1.576111 | 1.279386 | 2.208852 | 0.318159 |
| securesphere | source | 25 | 3.530736 | 2.441734 | 5.102744 | 0.735886 |

Paired clean-control overhead (SecureSphere total minus plain pipeline total): n=5, mean=144.678882 s, min=100.066069 s, max=169.932207 s, sample std dev=26.481085 s.

## Limits of this evaluation

- These are fixed, small, synthetic single-problem repositories and explicitly controlled artifact/base-image/request mutations, not a representative prevalence or precision/recall benchmark.
- Both methods execute the same trusted offline install/test/build profile and final-image assembly from the declared runtime base. Provisioning/downloads are excluded; source checks and OSV still depend on the recorded tooling/advisory state and network. Method order alternates by replicate; scenario order and cache warmth can still affect latency.
- The ordinary baseline has no security/admission verifier. A failed command is operational failure, not successful vulnerability detection; an absent security gate is not a claim that Kubernetes admitted an image.
- SecureSphere runs real verifiers and normal OPA gates. Timing wrappers call those functions without fabricating responses. The tamper case signs real bytes, changes the wheel, then calls the real signature verifier again before the normal signing gate.
- Unpinned requirements are rejected by native input validation before OPA; the recorded decision is input_rejected and the exception type is preserved, rather than inventing an OPA reason.
- Deployment observations use the real database-backed admission policy function, not a Kubernetes webhook request or Pod deployment. No runtime event is triggered by these scenarios; asynchronous runtime coverage/latency is outside this comparison.
- Source signatures remain optional in this configuration; unsigned-source and lockfile-only SBOM warnings are recorded honestly and do not count as a detected seeded problem.
- The control has no intentionally seeded problem. Any genuine scanner/integrity finding is retained as an unexpected control signal (a false-positive candidate), not hidden as an operational error. New advisories or fixture drift require review before calling it a confirmed false positive.
- Per-stage rows are actual calls: input validation and OPA can run multiple times, and failed pipelines short-circuit. Profile detail rows are nested inside baseline build_profile and must not be double-counted.
- Timings include container startup, archive/image transport and raw-output instrumentation. Baseline checkout and SecureSphere immutable-source archiving are implemented differently; the paired total is measured end-to-end prototype overhead, not an isolated scanner microbenchmark.
- Each row links its raw record. Missing capabilities are marked not_run and need the exact reproduction command below, not a substituted successful fixture.

## Reproduce

From the project root after provisioning the dedicated evaluation state:

```text
python evaluation/provision.py
python evaluation/run_experiments.py --runs 5
python evaluation/plot_results.py
```

## No-seeded-problem control observations

SecureSphere reported 0 unexpected security signal(s) across 5 assessable control trial(s). This is a repeated controlled input, not a population false-positive rate or an automatically confirmed false-positive count.

## Not run or not assessable in this environment

- tampered_artifact / securesphere / replicate 1: An actual command or verifier could not complete; inspect the linked raw record. Raw: `final-phase1-20261207-v2/tampered_artifact/1/securesphere/record.json`.
- tampered_artifact / securesphere / replicate 2: An actual command or verifier could not complete; inspect the linked raw record. Raw: `final-phase1-20261207-v2/tampered_artifact/2/securesphere/record.json`.
- tampered_artifact / securesphere / replicate 3: An actual command or verifier could not complete; inspect the linked raw record. Raw: `final-phase1-20261207-v2/tampered_artifact/3/securesphere/record.json`.
- tampered_artifact / securesphere / replicate 4: An actual command or verifier could not complete; inspect the linked raw record. Raw: `final-phase1-20261207-v2/tampered_artifact/4/securesphere/record.json`.
- tampered_artifact / securesphere / replicate 5: An actual command or verifier could not complete; inspect the linked raw record. Raw: `final-phase1-20261207-v2/tampered_artifact/5/securesphere/record.json`.

Run the exact reproduction commands above on the demo laptop. Do not substitute synthetic successful outputs.

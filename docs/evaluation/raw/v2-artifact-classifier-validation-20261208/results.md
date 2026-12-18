# SecureSphere conventional-CI comparison

Results below are calculated only from the saved actual trial records.

## Detection observations

| Scenario | Plain pipeline detected / assessable | SecureSphere detected / assessable | SecureSphere boundary and actual reasons | Not assessable |
| --- | --- | --- | --- | --- |
| tampered_artifact | 0 / 5 | 5 / 5 | signing; artifact_size_mismatch; failed_stage:signing | 0 |

A detector count is not a count of CVEs. `Not assessable` includes operational errors and explicitly unrun scenarios; those observations are never counted as either successful detection or a clean result.
The detection table selects recorded first-boundary/seed reason codes. The complete native reason union remains in CSV and raw records; downstream blocked-stage reasons are not additional detections.

## Latency

| Scenario | Method | n | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| tampered_artifact | baseline | 5 | 9.474778 | 8.804775 | 10.976362 | 0.867055 |
| tampered_artifact | securesphere | 5 | 17.778177 | 16.464935 | 20.371766 | 1.516220 |

### Per-stage observations

| Method | Stage | n calls | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| baseline | build_profile | 5 | 2.423980 | 2.222583 | 2.979565 | 0.313285 |
| baseline | checkout | 5 | 4.109168 | 3.911054 | 4.417895 | 0.224934 |
| baseline | cleanup | 5 | 0.405021 | 0.380789 | 0.451729 | 0.027781 |
| baseline | container_build | 5 | 1.489575 | 1.309723 | 1.953443 | 0.267036 |
| baseline | profile_detail:build | 5 | 0.784020 | 0.748825 | 0.824982 | 0.033420 |
| baseline | profile_detail:install | 5 | 0.755422 | 0.673199 | 0.992403 | 0.135445 |
| baseline | profile_detail:test | 5 | 0.112725 | 0.104676 | 0.125704 | 0.008204 |
| securesphere | build | 5 | 3.438060 | 3.175133 | 3.775373 | 0.259574 |
| securesphere | dependency | 5 | 1.737494 | 1.403383 | 2.115919 | 0.296319 |
| securesphere | input_validation | 20 | 0.967591 | 0.794320 | 1.146244 | 0.089555 |
| securesphere | policy | 30 | 0.163642 | 0.128182 | 0.269944 | 0.030629 |
| securesphere | sbom | 5 | 2.022450 | 1.563220 | 3.083763 | 0.626745 |
| securesphere | signing | 5 | 1.708144 | 1.514230 | 2.230151 | 0.294644 |
| securesphere | source | 5 | 3.500396 | 3.323925 | 3.949855 | 0.255839 |

Paired clean-control overhead was not calculated: no completed baseline/SecureSphere pair was available.

## Limits of this evaluation

- These are fixed, small, synthetic single-problem repositories and explicitly controlled artifact/base-image/request mutations, not a representative prevalence or precision/recall benchmark.
- Both methods execute the same trusted offline install/test/build profile and final-image assembly from the declared runtime base. Provisioning/downloads are excluded; source checks and OSV still depend on the recorded tooling/advisory state and network. Method order alternates by replicate; scenario order and cache warmth can still affect latency.
- The ordinary baseline has no security/admission verifier. A failed command is operational failure, not successful vulnerability detection; an absent security gate is not a claim that Kubernetes admitted an image.
- SecureSphere runs real verifiers and normal OPA gates. Timing wrappers call those functions without fabricating responses. The tamper case signs real bytes, changes the wheel, then calls the real signature verifier again before the normal signing gate. A native artifact-size mismatch rejects before another cryptographic CLI verification of the changed bytes.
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

SecureSphere reported 0 unexpected security signal(s) across 0 assessable control trial(s). This is a repeated controlled input, not a population false-positive rate or an automatically confirmed false-positive count.

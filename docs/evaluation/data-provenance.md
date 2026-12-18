# Evaluation evidence and accounting

The measured cohort is `final-phase1-20261207-v2`. Its [experiment metadata](raw/final-phase1-20261207-v2/experiment.json) records the actual start time, fixture manifest and collector hashes, configured image identities, and declared scope. [Results](../../evaluation/results.md) and the CSV files are derived reports; native tool reports, command output and original trial records remain under [raw/](raw/).

## What ran

The baseline actually cloned, installed, tested, built a wheel and assembled an image. SecureSphere processed the same fixture commit and declared runtime-base input through its real verification services, normal policy gates and database-backed admission policy. Both used the same trusted offline application build profile. This comparison did not submit a Kubernetes admission request or trigger Falco; those are separate demonstration tasks.

Provisioning was outside the timed trials. The [frozen manifest](raw/provisioning/frozen-20261207T145524016030Z/freeze-manifest.json) identifies the actual tools, images, public key and Trivy database. The [post-collection check](raw/final-phase1-20261207-v2/freeze-check-after-collection.json) recomputed the configured-input, database, public-key and fixture-manifest hashes and found them unchanged. Live OSV advisory queries and host scheduling remain sources of variability. Raw command logging and container/image transport are included in elapsed times.

## Classification correction

The original collector classified a post-signing artifact mutation as an operational error because it recognized only `artifact_digest_mismatch`. The unchanged native verifier checked the artifact length first and returned `artifact_size_mismatch`; the normal signing policy denied it. The actual signing-stage observations also record different artifact hashes before and after the controlled append.

The correction changes the derived detection classification, caught stage and explanatory reason only. Original trial JSON, native reports, policy decisions, hashes and measured durations are retained unchanged. The [correction manifest](raw/final-phase1-20261207-v2/accounting-correction/correction-manifest.json) and derived copies identify their original records and the classification revision. Analysis must validate those links and reject any change to measurement or other nonclassification fields. A denied size binding is a real integrity detection, not a successful cryptographic verification of the altered bytes.

The [supplemental classifier validation](raw/v2-artifact-classifier-validation-20261208/results.md) subsequently repeated the actual artifact experiment with the corrected collector. Those observations remain separate and are not included in the accepted cohort's timing or detection denominators. Captured raw files and analysis-input CSV files bypass Git line-ending conversion so their recorded byte hashes survive publication.

## Archived diagnostics

The early `experiment-20261207T144226Z-cb724380` attempt could not initialize the Docker client configuration in its read-only controller. The later `experiment-20261207T144552Z-980a3a63` clean smoke reached admission successfully, but predates the final cleanup accounting and is excluded from final timing statistics.

`final-phase1-20261207` was intentionally interrupted after a portability review found two owners for baseline cleanup. `v2-preflight-clean-20261207` validated the revised cleanup before the final cohort. The early runs and smoke exports are in the local cleanup archive. The measured comparison uses the final cohort identified above.

## Source scan and private material

A [development-history source scan](raw/source-audit/command.json) reported a generic-key match in derived fixture metadata. The matched value was an actual file SHA-256 stored beside a filename containing `secret`; it was not a credential. The metadata now separates the path and hash into distinct fields, retaining the measured hash values. The original redacted finding remains available. No Gitleaks rule, exclusion, allowlist or security gate was changed. That original metadata shape remains in the unpublished development history; this document does not claim that history passes a full source scan. Corrected task commits are prepared on the existing contributor branch without rewriting its published history.

The [canonical-history scan](raw/source-audit/phase1-pre-results-canonical/command.json) also found generic-key matches in native Trivy image-history metadata. Those values identify the public Python release verification key, as confirmed by the [official Docker Python template](https://github.com/docker-library/python/blob/master/Dockerfile-linux.template) and its [saved response](raw/source-audit/python-image-public-key-reference/request.json). Native reports and redacted findings are retained unchanged; the fail-closed gate still denies that platform snapshot. A passing test suite is therefore not a passing platform self-release. The planned live demonstration must identify its separately declared clean controlled application repository and actual commit, whose own source scan must pass. This is a context-dependent scanner false-positive and self-hosting limitation, not permission to bypass the source gate.

After uploading the complete Phase 1 evidence, the [full canonical scan](raw/source-audit/phase1-complete-canonical/command.json) also included the repeated native report copies. The [per-finding review](raw/source-audit/phase1-complete-canonical/public-fingerprint-review.json) checked every reported line in its exact Git commit against that official public fingerprint. The deny remains intact. The [publication comparison](raw/publication/phase1-tree-and-evidence-comparison.json) separately verified that the contributor tree matches the completed local snapshot and preserves the recorded CSV/raw-record hashes.

The [privacy check](raw/privacy/after-phase1-collection.json) compared exported evidence against actual local credential values and private-key markers without exporting those values. It found no match. This check covers known credentials and encodings; it is not a proof that every possible sensitive datum is absent. Seeded token patterns are non-live, generated only in controlled child repositories, and native Gitleaks output is redacted.

The [protected-resource snapshot](raw/isolation/after-phase1-collection.json) records existing stack and historical cluster identities through read-only Docker inspection. It does not establish byte-for-byte database contents. Evaluation uses its own explicitly owned resources and never runs lifecycle or SQL commands against those protected containers.

## Interpretation

Repeated fixed fixtures establish repeatability for the declared inputs. They do not estimate population precision, recall, vulnerability prevalence or a general false-positive rate. A clean control establishes only that these checks did not find an issue in that input at that time. A vulnerability match does not establish exploitability. Early rejection avoids downstream work, so a negative elapsed difference is not a faster successful secure release. These are measurements of a local prototype.

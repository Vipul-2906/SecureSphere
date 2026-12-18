# Controlled comparison design

## Scope and authority

The evaluation compares a deliberately plain checkout/install/test/build path
with the same controlled input through SecureSphere's existing verification
services and policy gates. It is a local prototype experiment, not an accuracy
claim about conventional CI/CD in general. Fixture definitions and expected
outcomes are inputs; measured outcomes must come from saved command output.

The fixture manifest lives at `evaluation/fixtures/manifest.json`. Materialized
repositories, local signing keys, artifacts, image archives, package caches and
database state belong outside the platform checkout. Keep a separate disposable
database and evaluation-owned Docker resources. Do not use the pre-existing
`securesphere` stack, its database, volumes, private keys or runtime releases.

## Inputs and fault boundaries

| Case | Single intentional problem | Genuine check required |
| --- | --- | --- |
| Committed secret | A non-live token pattern committed to the fixture's own history | Actual Gitleaks history scan and source policy decision |
| Vulnerable dependency | An old pinned package in the lockfile | Actual OSV result for that exact lockfile and advisory identifiers |
| Unpinned requirements | An inequality in place of an exact pin | Existing pipeline input validation; OPA is not reached if preflight refuses the input |
| Tampered artifact | Wheel bytes changed after real signing | Actual public-key signature/provenance re-verification, then the existing gate |
| Vulnerable image | Seeded vulnerable package in an evaluation-only runtime base | Actual immutable-image scan with a blocking severity and its native gate reason |
| Digest mismatch | Different explicit image manifest digest requested after a genuine approved release | Existing admission authorization against the real finalized release evidence |
| Control | No intentionally seeded problem | The same real tools and gates; record warnings, gaps and false blocks honestly |

Later-boundary faults retain the control repository contents and declare the
mutation as another experimental input. They are not falsely described as
repository-file defects. The artifact case may instrument the signing boundary
to call the real signer, alter the actual wheel, and return the real verifier's
failed evidence. Such a wrapper is fault injection and timing instrumentation;
it must never replace a tool result with an invented payload.
Verification can reject an altered artifact at its size/digest binding check
before reaching a cryptographic verification command. Report the actual native
reason; do not describe that outcome as an executed bad-signature CLI check.

Admission policy evaluation and a live Kubernetes webhook exercise are distinct
claims. A call to the actual database-backed admission verifier can demonstrate
policy denial. Only a real Kubernetes API request against a configured webhook
demonstrates enforcement by Kubernetes. State which path actually ran.

## Baseline and measurement

Both paths use the same fixture commit, declared dependencies, configured
runtime-base input and application test. The baseline performs no secret,
dependency, SBOM, signature, image-policy or admission verification. It must
actually run its install/test/build commands; a scripted unconditional success
would not be a baseline measurement. Controlled fixture code is trusted test
input, not an arbitrary submitted GitHub repository.

Package/image/tool provisioning is separate from timed repetitions. Record
immutable image identities, package hashes, tool versions, vulnerability
database identity and cache policy. Do not silently change the runtime base or
dependency version between paired observations. Preserve run order so cache
warming and network variability remain visible.

Measure stage and total elapsed time with a monotonic clock. Keep individual
observations, then compute mean, minimum, maximum and sample standard deviation
from actual observed runs. Per-stage samples include only stages that executed;
an early-blocked stage is not a zero-duration stage. Keep infrastructure errors
separate from detection, security gate denial and ordinary application failure.

Total overhead is the paired gated duration minus the paired baseline duration.
An early denial can finish sooner because later work never ran; that does not
establish a faster successful secure build. The control route is the clearest
latency comparison for completed paths. Per-stage charts must say whether they
show measured added check time or a difference between directly comparable
common stages; do not imply that an unmatched stage has a measured baseline.

## Output and limits

Retain raw stdout/stderr, tool exit status, native reasons, stage durations,
resolved input identities and environment failures under `docs/evaluation/raw/`.
Redact the seeded token, never log private signing keys or passwords, and retain
hashes of evidence files. Generated result tables and charts must be derived
from these observations and must not replace missing data with optimistic
expected outcomes.

The plain baseline's lack of security checks is intentional, not a claim that
all existing CI platforms lack such checks. Seeded cases are a small synthetic
sample and are not a representative vulnerability corpus. Advisory results and
scanner databases are time-dependent. A known package advisory is not proof that
an affected function is reachable. A successful control is not proof of
security. Local operator keys do not establish hosted workflow identity,
transparency-log inclusion, complete inventory parity or production readiness.

If a required capability is unavailable, mark that scenario or comparison as
`not run in this environment`, retain the actual failure and give the exact
reproduction command. Do not present unit-test mocks, saved evidence, expected
results or a replay as a live experiment.

# SecureSphere architecture

SecureSphere binds evidence to one run and commit. The first six stages execute
in the trusted local release runner. OPA/Rego evaluates the required evidence at
each boundary. Deployment admission and runtime feedback are separate later
stages in the same PostgreSQL evidence store.

```mermaid
flowchart LR
    SRC[Operator-configured Git commit]
    subgraph VERIFY[Trusted six-stage verification]
      S[1 · Source]
      D[2 · Dependency]
      B[3 · SBOM]
      C[4 · Build]
      A[5 · Artifact signing]
      I[6 · Final image scan and digest]
      S --> D --> B --> C --> A --> I
    end
    OPA[OPA / Rego gate]
    DB[(PostgreSQL evidence, decisions and audit)]
    ADMIT[7 · Kubernetes admission]
    POD[Verified workload]
    FALCO[8 · Falco event]
    CORR[Authenticated event correlation]
    REVOKE[Finalize digest trust withdrawal]
    UI[Read-only reporting dashboard]

    SRC --> S
    VERIFY --> OPA
    OPA -->|required evidence allows| DB
    OPA -->|deny, unavailable or incomplete| DB
    DB --> ADMIT
    I -->|exact OCI digest| ADMIT
    ADMIT --> OPA
    ADMIT -->|allow exact image| POD
    POD --> FALCO --> CORR
    CORR -->|verified Pod UID, container and digest| DB
    DB --> REVOKE
    REVOKE -->|future requests for this digest deny| ADMIT
    DB --> UI
```

## Stage boundaries

1. **Source:** `source_verifier.py` checks the selected Git checkout and commit,
   optional commit-signature policy and full Git history with platform-controlled
   Gitleaks rules.
2. **Dependency:** `dependency_verifier.py` checks supported pinned dependency
   inputs against OSV advisories. Unknown advisory severity is blocking.
3. **SBOM:** `sbom_verifier.py` generates CycloneDX and SPDX with Syft, binds the
   inventory to dependency inputs and can compare lockfile packages with
   installed Python distribution metadata extracted from the runtime image.
4. **Build:** `build_verifier.py` delegates the constrained package build to the
   trusted controller/builder. Build evidence carries run, commit, builder and
   artifact identities.
5. **Artifact signing:** `signing_verifier.py` verifies Cosign signatures and
   provenance with the configured operator public key, including exact artifact
   digest and expected run/commit.
6. **Final image:** `container_verifier.py` builds from the signed release,
   scans the immutable image with Trivy, enforces the configured severity floor,
   and verifies the final OCI manifest signature when the full launcher requests
   signing.
7. **Deployment:** `deployment_verifier.py` requires a digest-pinned registry
   reference and finalized passing evidence. The Kubernetes webhook independently
   authorizes Pod create/update requests, including namespace, run annotation and
   exact approved digest, then records the decision/audit event.
8. **Runtime:** `runtime.py` accepts only authenticated collector requests.
   `runtime_verifier.py` validates event freshness, registered rule identity and
   Kubernetes-observed Pod/container/digest correlation before appending runtime
   evidence and finalizing a digest-level denial. The next admission rechecks
   that state. Existing Pods are not automatically terminated.

## Trust and storage

`pipeline_service.py` orders the first six verifiers and passes accumulated
evidence and errors to the policy gate. The gates fail closed for missing,
failed, duplicated or malformed required evidence and when OPA cannot evaluate.
The exact six synchronous stage names are `source`, `dependency`, `sbom`,
`build`, `signing`, `container`; they do not include deployment/runtime.

SQLAlchemy models/migrations persist pipeline runs, evidence records, policy
decisions, decision/evidence associations and audit events. Database triggers
prevent edits to finalized policy decisions and prevent mutation of append-only
evidence/audit associations. Dashboard/reporting routes use a separate
read-oriented credential and never authorize deployment.

## Separate repository assessment path

The assessment workspace is served under `/scan/`; its API and bounded workers
are implemented in `backend/app/assessments.py` and
`backend/app/services/github_assessment.py`. It fetches a static repository
snapshot, runs configured scanners, persists an assessment report and coverage
limits, then returns it to the UI. Submitted repositories are not passed into
the trusted release build/deploy path. Its results do not constitute the eight
stage release verification.

The current implementations and remaining boundaries are summarized in the
[limitations](limitations.md) and [implementation reference](implementation-reference.md).

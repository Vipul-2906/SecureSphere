# Limitations and trust boundaries

SecureSphere 1.0.0 is a local prototype. Its evidence supports bounded decisions
for configured inputs; it does not certify a project, prove all threats absent,
or provide production operations.

## Identity, signatures and transparency

- **Hosted workflow identity is not verified.** The build records a configured
  builder identity and binds artifacts to source/run metadata, but it does not
  authenticate a GitHub Actions, Jenkins or other hosted workflow identity.
  Optional Git commit signatures establish only the configured Git signature
  check; they do not establish branch protection or author authorization.
- **Transparency log inclusion is not verified.** Local Cosign verification
  uses operator-controlled offline keys and explicitly does not prove Rekor
  inclusion or keyless identity. The provenance statement is not a SLSA level
  certification.
- **Final-image signature scope is local.** The full launcher requests a detached
  offline-key signature over the exact final OCI manifest and verifies it with
  the configured public key. This is not a keyless signature, a registry-side
  signature distribution service or a public transparency record. If requested
  signing cannot run or verify, the full local gate fails closed.

## Inventory and scanning

- **Installed inventory parity is partial.** The optional runtime inventory
  compares Python distribution metadata with the declared locked packages. It
  does not prove exhaustive parity between every file/layer in the final image
  and an independently resolved dependency graph.
- **Vulnerability and source coverage is bounded.** OSV/Trivy databases and
  supported input formats determine what can be found. No advisory is not proof
  of package safety. The code checks are targeted patterns, not general SAST,
  dynamic testing or penetration testing. No malware/malicious-package detector
  is implemented.
- **Assessment differs from release verification.** The `/scan/` feature reads
  a bounded static GitHub snapshot. It does not execute repository code or build
  the submitted repository. A report's no-findings result covers only the
  recorded commit, files, tools and checks.
- **Release scanning is scoped to the candidate's history.** The CI checkout
  contains the candidate and the full commit history leading to it. The
  [evaluation archive](evaluation/data-provenance.md#source-scan-and-private-material)
  records the false-positive findings from the earlier evidence-bearing snapshot.

## Runtime, authorization and operations

- **A runtime sensor being Ready does not prove coverage.** Falco rules cover
  selected syscall attempts. Sensor presence and one correlated event do not
  establish continuous event delivery, host coverage, loss detection or an
  absence of malicious behavior.
- **Revocation affects future admission.** A verified runtime event withdraws
  trust for its exact image digest. Existing workloads are not automatically
  evicted or stopped.
- **Single-operator access control.** The local service uses API/reporting
  credentials and a trusted local runner. It has no multi-tenant identity,
  role-based operator authorization, approval separation or enterprise audit
  identity system.
- **No production PKI.** Runner and local cluster identities are locally
  generated/self-managed certificates and keys. There is no certificate
  authority lifecycle, HSM/KMS integration, key rotation service, disaster
  recovery or managed production secret store.
- **Availability and scale are local.** The design uses one local Compose
  project, PostgreSQL, one Kind cluster and one trusted runner. High availability,
  multi-cluster operations, durable external queues and production backup/
  retention are outside scope.
- **No automatic incident response.** A gate records evidence and denies a
  disallowed release. Operators remain responsible for investigation,
  remediation, deployed-workload response and recovery.

## Evaluation and demonstration limits

The comparison in [`evaluation/results.md`](../evaluation/results.md) uses small
controlled repositories, seeded faults and a plain pipeline without a security
verifier. It does not measure population precision/recall or compare with a fully
configured commercial CI/security stack. The live demo depends on Docker, network
access and a compatible Kind/Falco host. The [final rehearsal](../FINAL_STATUS.md)
records one isolated local deployment and runtime response. Replay shows the
saved run and its original timestamps.

For exact implementation boundaries, use the [architecture](architecture.md),
[implementation reference](implementation-reference.md), and
[differences from the project report](deviations.md).

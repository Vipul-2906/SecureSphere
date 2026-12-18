# SecureSphere glossary

| Term | Meaning in this project |
| --- | --- |
| **SBOM** | Software Bill of Materials: a machine-readable inventory of software components. SecureSphere emits CycloneDX and SPDX from Syft. |
| **in-toto** | A framework and statement format for describing/verifying steps and materials in a software supply chain. Here the provenance statement is bound to the build; it is not a SLSA certification. |
| **SLSA** | Supply-chain Levels for Software Artifacts: a set of supply-chain security requirements. SecureSphere uses related provenance concepts but does not claim a SLSA level. |
| **Provenance** | Evidence describing how an artifact was produced, including its source/run/builder identity and artifact digest. |
| **Admission controller** | A Kubernetes API-server hook that validates a workload request before Kubernetes stores it. SecureSphere checks the authorized run and exact image digest. |
| **Falco** | A runtime threat-detection system that observes selected kernel/system events and emits alerts. A running sensor does not by itself prove complete event coverage. |
| **OPA / Rego** | Open Policy Agent evaluates structured policy input; Rego is its policy language. SecureSphere uses it for evidence and deployment decisions. |
| **TOCTOU** | Time-of-check to time-of-use gap: an object can change between validation and use. Binding approval and admission to the same immutable digest reduces image-substitution risk. |
| **mTLS** | Mutual TLS: both client and server authenticate certificates while establishing an encrypted connection. SecureSphere uses it between API and trusted runner. |
| **Digest binding** | Associating a decision with a cryptographic content hash, such as an OCI manifest SHA-256, so a tag or different image cannot inherit approval. |

See the [architecture](architecture.md) for these terms in the data flow and the
[limitations](limitations.md) for the boundaries of each claim.

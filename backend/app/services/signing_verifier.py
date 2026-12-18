"""Stage 5: offline, operator-key Cosign signatures and in-toto provenance.

Only the trusted controller handles keys. Repository/build code never receives
them. Verification requires independently configured trust and expected inputs;
neither a release manifest nor its embedded public-key hint grants trust.
"""
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
import time
import uuid


COSIGN_VERSION = "v3.1.6"
METADATA_DIRECTORY = "securesphere-signatures"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024


class SigningVerificationError(RuntimeError):
    """Trusted configuration or a signing tool could not complete."""


class ArtifactRejected(SigningVerificationError):
    """A release failed an integrity or cryptographic check (stable reason code)."""


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _digest(value) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def _no_links(path: Path):
    if any(_link(part) for part in (path, *path.parents)):
        raise ArtifactRejected("symlink_or_junction")


@dataclass(frozen=True)
class TrustConfig:
    public_key: Path
    cosign_path: str = "cosign"
    builder_id: str = "urn:securesphere:builder:docker:v1"
    timeout_seconds: int = 300

    def __post_init__(self):
        if not self.public_key.is_absolute():
            raise SigningVerificationError("Trusted public key must use an absolute path.")
        if not re.fullmatch(r"(?:https://|urn:)[^\s\x00]{1,490}", self.builder_id):
            raise SigningVerificationError("A trusted builder URI is required.")
        if not 1 <= self.timeout_seconds <= 900:
            raise SigningVerificationError("Signing timeout must be between 1 and 900 seconds.")


@dataclass(frozen=True)
class SigningConfig:
    trust: TrustConfig
    private_key: Path

    def __post_init__(self):
        if not self.private_key.is_absolute():
            raise SigningVerificationError("Signing key must use an absolute path.")


def get_trust_config() -> TrustConfig:
    try:
        return TrustConfig(
            public_key=Path(os.environ.get("SECURESPHERE_SIGNING_PUBLIC_KEY", "")),
            cosign_path=os.environ.get("SECURESPHERE_COSIGN", "cosign"),
            builder_id=os.environ.get("SECURESPHERE_SIGNING_BUILDER_ID", "urn:securesphere:builder:docker:v1"),
            timeout_seconds=int(os.environ.get("SECURESPHERE_SIGNING_TIMEOUT", "300")),
        )
    except (ValueError, TypeError) as exc:
        raise SigningVerificationError("Invalid signing trust configuration.") from exc


def get_signing_config() -> SigningConfig | None:
    enabled = os.environ.get("SECURESPHERE_SIGNING_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise SigningVerificationError("SECURESPHERE_SIGNING_ENABLED must be true or false.")
    if enabled == "false":
        return None
    return SigningConfig(get_trust_config(), Path(os.environ.get("SECURESPHERE_SIGNING_KEY", "")))


def _key_bytes(path: Path, forbidden_roots: tuple[Path, ...]) -> bytes:
    try:
        _no_links(path)
        if any(path.resolve().is_relative_to(root.resolve()) for root in forbidden_roots):
            raise SigningVerificationError("Keys must be outside the checkout and artifact storage.")
        if not path.is_file() or not 1 <= path.stat().st_size <= 65536:
            raise SigningVerificationError("A readable local signing/trust key is required.")
        return path.read_bytes()
    except (OSError, ArtifactRejected) as exc:
        raise SigningVerificationError("Signing/trust key could not be safely read.") from exc


def _json_file(path: Path, *, with_bytes=False):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    try:
        _no_links(path)
        if not path.is_file() or not 1 <= path.stat().st_size <= MAX_JSON_BYTES:
            raise ArtifactRejected("missing_or_oversized_metadata")
        data = path.read_bytes()
        if len(data) > MAX_JSON_BYTES:
            raise ArtifactRejected("missing_or_oversized_metadata")
        value = json.loads(data, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid constant")))
        return (value, data) if with_bytes else value
    except (OSError, ValueError, RecursionError) as exc:
        raise ArtifactRejected("invalid_metadata") from exc


def _relative(name: str) -> Path:
    if not isinstance(name, str) or not name or len(name) > 1024 or "\\" in name or ":" in name or "\x00" in name:
        raise ArtifactRejected("unsafe_artifact_path")
    parts = name.split("/")
    if PurePosixPath(name).is_absolute() or any(p in {"", ".", "..", ".git"} for p in parts):
        raise ArtifactRejected("unsafe_artifact_path")
    return Path(*parts)


def _inventory(root: Path) -> set[str]:
    _no_links(root)
    if not root.is_dir():
        raise ArtifactRejected("missing_artifact_directory")
    files, pending, count = set(), [root], 0
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                count += 1
                if count > 10000:
                    raise ArtifactRejected("too_many_files")
                path = Path(entry.path)
                if _link(path):
                    raise ArtifactRejected("symlink_or_junction")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.add(path.relative_to(root).as_posix())
                else:
                    raise ArtifactRejected("non_regular_artifact")
    return files


def _build_inputs(build: dict, expected_run_id: str, expected_commit: str):
    try:
        details = build["details"]
        artifacts = details["artifacts"]
        if (build["stage"] != "build" or build["status"] != "pass"
                or build["pipeline_run_id"] != expected_run_id or details["commit_hash"] != expected_commit
                or details["input_identity"]["commit_hash"] != expected_commit
                or not _sha(details["sbom_sha256"]) or not _sha(details["source_archive_sha256"])
                or details["build_profile_sha256"] != _digest(details["build_profile"])
                or not isinstance(details["started_at"], str) or not isinstance(build["checked_at"], str)
                or not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 64):
            raise ArtifactRejected("invalid_build_identity")
        names, total = set(), 0
        for artifact in artifacts:
            if set(artifact) != {"path", "size_bytes", "sha256"}:
                raise ArtifactRejected("invalid_artifact_inventory")
            name = _relative(artifact["path"]).as_posix()
            if name.split("/")[0].casefold() == METADATA_DIRECTORY or name.casefold() in names:
                raise ArtifactRejected("duplicate_or_reserved_artifact")
            names.add(name.casefold())
            if not _sha(artifact["sha256"]) or type(artifact["size_bytes"]) is not int or artifact["size_bytes"] < 0:
                raise ArtifactRejected("invalid_artifact_inventory")
            total += artifact["size_bytes"]
        if total > MAX_ARTIFACT_BYTES:
            raise ArtifactRejected("artifacts_too_large")
        return details, artifacts
    except (KeyError, TypeError, ValueError) as exc:
        raise ArtifactRejected("invalid_build_evidence") from exc


def _statement(build: dict, artifact: dict, builder_id: str) -> dict:
    details = build["details"]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": artifact["path"], "digest": {"sha256": artifact["sha256"]}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": "urn:securesphere:build:docker:v1",
                "externalParameters": {"buildProfile": details["build_profile"],
                                       "inputIdentity": details["input_identity"]},
                "resolvedDependencies": [
                    {"uri": "urn:securesphere:source-archive", "digest": {"sha256": details["source_archive_sha256"]}},
                    {"uri": "urn:securesphere:sbom", "digest": {"sha256": details["sbom_sha256"]}},
                    {"uri": "urn:securesphere:build-evidence", "digest": {"sha256": _digest(build)}},
                ],
            },
            "runDetails": {"builder": {"id": builder_id},
                           "metadata": {"invocationId": build["pipeline_run_id"],
                                        "startedOn": details["started_at"], "finishedOn": build["checked_at"]}},
        },
    }


def _copy_artifacts(root: Path, destination: Path, artifacts: list[dict]):
    for artifact in artifacts:
        relative = _relative(artifact["path"])
        source, target = root / relative, destination / relative
        _no_links(source)
        if not source.is_file() or source.stat().st_size != artifact["size_bytes"]:
            raise ArtifactRejected("artifact_size_mismatch")
        target.parent.mkdir(parents=True, exist_ok=True)
        digest, size = hashlib.sha256(), 0
        with source.open("rb") as incoming, target.open("xb") as outgoing:
            while chunk := incoming.read(65536):
                size += len(chunk)
                if size > artifact["size_bytes"]:
                    raise ArtifactRejected("artifact_size_mismatch")
                digest.update(chunk)
                outgoing.write(chunk)
        if size != artifact["size_bytes"] or digest.hexdigest() != artifact["sha256"]:
            raise ArtifactRejected("artifact_digest_mismatch")


class _Cosign:
    def __init__(self, config: TrustConfig, workspace: Path):
        self.executable = shutil.which(config.cosign_path)
        if not self.executable:
            raise SigningVerificationError("Pinned Cosign executable is required.")
        self.deadline = time.monotonic() + config.timeout_seconds
        self.env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
        self.env.update({"HOME": str(workspace), "USERPROFILE": str(workspace)})
        # This explicitly selects key-only signing with no network services.
        self.offline = workspace / "offline-signing.json"
        self.offline.write_bytes(_canonical({"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                                             "rekorTlogConfig": {}, "tsaConfig": {}}))
        try:
            result = subprocess.run([self.executable, "version", "--json"], env=self.env,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=self.remaining(), check=False)
            if result.returncode or json.loads(result.stdout).get("gitVersion") != COSIGN_VERSION:
                raise SigningVerificationError("Cosign version must be " + COSIGN_VERSION + ".")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise SigningVerificationError("Cosign version check could not complete.") from exc

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise SigningVerificationError("Signing/verification time limit exceeded.")
        return remaining

    def run(self, *args, signing=False):
        env = self.env.copy()
        if signing:
            if "COSIGN_PASSWORD" not in os.environ:
                raise SigningVerificationError("COSIGN_PASSWORD must be explicitly configured for signing.")
            env["COSIGN_PASSWORD"] = os.environ["COSIGN_PASSWORD"]
        try:
            result = subprocess.run([self.executable, *args], env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=self.remaining(), check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SigningVerificationError("Cosign operation could not complete within its limit.") from exc
        if result.returncode:
            if signing:
                raise SigningVerificationError("Cosign signing failed; no signed release was accepted.")
            raise ArtifactRejected("signature_or_attestation_not_trusted")


def _evidence(run_id: str, passed: bool, details: dict) -> dict:
    return {"evidence_id": f"signing-{uuid.uuid4().hex[:12]}", "pipeline_run_id": run_id,
            "stage": "signing", "status": "pass" if passed else "fail", "tool_name": "cosign",
            "tool_version": COSIGN_VERSION, "findings_count": 0 if passed else 1,
            "summary": ("Artifact signatures and in-toto provenance verified against configured trust."
                        if passed else "Signed artifact verification rejected the release."),
            "policy_decision": "not_evaluated", "checked_at": datetime.now(timezone.utc).isoformat(),
            "details": details}


def _expectations(run_id: str, commit: str):
    if not re.fullmatch(r"run-[a-f0-9]{12}", run_id) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit):
        raise SigningVerificationError("Expected build run and commit identities are required.")


def _records(artifacts):
    return [{"path": artifact["path"], "signature_bundle": f"{i:04}.signature.sigstore.json",
             "attestation_bundle": f"{i:04}.attestation.sigstore.json"} for i, artifact in enumerate(artifacts)]


def verify_signed_build(artifact_directory: Path, *, config: TrustConfig,
                        expected_run_id: str, expected_commit: str) -> dict:
    """Verify an exported release with a public key only; altered/unsigned fails."""
    _expectations(expected_run_id, expected_commit)
    public_key = _key_bytes(config.public_key, (artifact_directory,))
    try:
        files = _inventory(artifact_directory)
        metadata = artifact_directory / METADATA_DIRECTORY
        manifest, manifest_bytes = _json_file(metadata / "release.json", with_bytes=True)
        if not isinstance(manifest, dict) or set(manifest) != {"schema_version", "build_evidence", "artifacts"} or manifest["schema_version"] != 1:
            raise ArtifactRejected("invalid_release_manifest")
        build = manifest["build_evidence"]
        details, artifacts = _build_inputs(build, expected_run_id, expected_commit)
        records = _records(artifacts)
        if manifest["artifacts"] != records:
            raise ArtifactRejected("invalid_bundle_inventory")
        metadata_names = {"release.json"} | {record[key] for record in records for key in ("signature_bundle", "attestation_bundle")}
        expected_files = {a["path"] for a in artifacts} | {METADATA_DIRECTORY + "/" + name for name in metadata_names}
        if files != expected_files:
            raise ArtifactRejected("missing_or_unlisted_files")
        # Freeze both artifacts and metadata before invoking external parsers.
        with tempfile.TemporaryDirectory(prefix="securesphere-verify-") as temporary:
            workspace = Path(temporary)
            snapshot = workspace / "artifacts"
            snapshot.mkdir()
            _copy_artifacts(artifact_directory, snapshot, artifacts)
            pub = workspace / "trusted.pub"
            pub.write_bytes(public_key)
            runner = _Cosign(config, workspace)
            bundle_digests = []
            metadata_size = 0
            for artifact, record in zip(artifacts, records):
                bundles = {}
                for key in ("signature_bundle", "attestation_bundle"):
                    # Parse bounded metadata and freeze the exact file bytes.
                    value, data = _json_file(metadata / record[key], with_bytes=True)
                    metadata_size += len(data)
                    if metadata_size > 8 * MAX_JSON_BYTES:
                        raise ArtifactRejected("metadata_too_large")
                    bundle_path = workspace / record[key]
                    bundle_path.write_bytes(data)
                    bundles[key] = (bundle_path, value)
                artifact_path = snapshot / _relative(artifact["path"])
                runner.run("verify-blob", "--key", str(pub), "--bundle", str(bundles["signature_bundle"][0]),
                           "--insecure-ignore-tlog=true", str(artifact_path))
                runner.run("verify-blob-attestation", "--key", str(pub), "--bundle", str(bundles["attestation_bundle"][0]),
                           "--type", "slsaprovenance1", "--insecure-ignore-tlog=true", str(artifact_path))
                try:
                    envelope = bundles["attestation_bundle"][1]["dsseEnvelope"]
                    statement_path = workspace / "verified-statement.json"
                    statement_path.write_bytes(base64.b64decode(envelope["payload"], validate=True))
                    statement = _json_file(statement_path)
                    if envelope["payloadType"] != "application/vnd.in-toto+json" or statement != _statement(build, artifact, config.builder_id):
                        raise ArtifactRejected("provenance_binding_mismatch")
                except (KeyError, TypeError, ValueError) as exc:
                    raise ArtifactRejected("invalid_attestation_payload") from exc
                bundle_digests.append({"path": artifact["path"], **{
                    key + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
                    for key, (path, _) in bundles.items()}})
                for key, (path, _) in bundles.items():
                    if (metadata / record[key]).read_bytes() != path.read_bytes():
                        raise ArtifactRejected("metadata_changed_during_verification")
            if _inventory(artifact_directory) != expected_files or (metadata / "release.json").read_bytes() != manifest_bytes:
                raise ArtifactRejected("release_changed_during_verification")
            recheck = workspace / "recheck"
            recheck.mkdir()
            _copy_artifacts(artifact_directory, recheck, artifacts)
        return _evidence(expected_run_id, True, {
            "commit_hash": expected_commit, "build_evidence_sha256": _digest(build),
            "sbom_sha256": details["sbom_sha256"], "artifacts": artifacts,
            "trusted_public_key_file_sha256": hashlib.sha256(public_key).hexdigest(),
            "builder_id": config.builder_id, "predicate_type": PREDICATE_TYPE,
            "bundles": bundle_digests, "signature_status": "verified", "attestation_status": "verified",
            "release_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "trust_mode": "operator_public_key", "transparency_log_verified": False,
            "workflow_identity_verified": False,
        })
    except ArtifactRejected as exc:
        return _evidence(expected_run_id, False, {"rejection_reason": str(exc), "signature_status": "not_verified"})
    except OSError as exc:
        raise SigningVerificationError("Signed artifact storage could not be read.") from exc


def sign_build_artifacts(build_evidence: dict, *, config: SigningConfig,
                         artifact_root: Path, source_repo: Path) -> dict:
    """Sign only successful build outputs, verify them, then publish sidecars."""
    run_id = build_evidence["pipeline_run_id"]
    commit = build_evidence.get("details", {}).get("commit_hash", "")
    _expectations(run_id, commit)
    public_key = _key_bytes(config.trust.public_key, (artifact_root, source_repo))
    private_key = _key_bytes(config.private_key, (artifact_root, source_repo))
    root = artifact_root / run_id
    try:
        _, artifacts = _build_inputs(build_evidence, run_id, commit)
        if _inventory(root) != {a["path"] for a in artifacts} or (root / METADATA_DIRECTORY).exists():
            raise ArtifactRejected("missing_unlisted_or_preexisting_metadata")
        with tempfile.TemporaryDirectory(prefix="securesphere-sign-") as temporary:
            workspace = Path(temporary)
            snapshot = workspace / "artifacts"
            snapshot.mkdir()
            _copy_artifacts(root, snapshot, artifacts)
            pub, key = workspace / "trusted.pub", workspace / "signer.key"
            pub.write_bytes(public_key)
            key.write_bytes(private_key)
            key.chmod(0o600)
            runner = _Cosign(config.trust, workspace)
            metadata = snapshot / METADATA_DIRECTORY
            metadata.mkdir()
            records = _records(artifacts)
            for artifact, record in zip(artifacts, records):
                artifact_path = snapshot / _relative(artifact["path"])
                runner.run("sign-blob", "--yes", "--key", str(key), "--signing-config", str(runner.offline),
                           "--bundle", str(metadata / record["signature_bundle"]), str(artifact_path), signing=True)
                statement_path = workspace / "statement.json"
                statement_path.write_bytes(_canonical(_statement(build_evidence, artifact, config.trust.builder_id)))
                runner.run("attest-blob", "--yes", "--key", str(key), "--signing-config", str(runner.offline),
                           "--statement", str(statement_path), "--bundle", str(metadata / record["attestation_bundle"]),
                           str(artifact_path), signing=True)
            (metadata / "release.json").write_bytes(_canonical({"schema_version": 1, "build_evidence": build_evidence, "artifacts": records}))
            result = verify_signed_build(snapshot, config=TrustConfig(pub, config.trust.cosign_path, config.trust.builder_id,
                                         max(1, int(runner.remaining()))), expected_run_id=run_id, expected_commit=commit)
            if result["status"] != "pass":
                return result
            # Recheck the original bytes; the verified snapshot never grants trust
            # to an artifact directory that changed while it was being signed.
            if _inventory(root) != {a["path"] for a in artifacts}:
                raise ArtifactRejected("artifacts_changed_during_signing")
            recheck = workspace / "recheck"
            recheck.mkdir()
            _copy_artifacts(root, recheck, artifacts)
            # Same-volume staging makes publication atomic on Windows and Linux.
            with tempfile.TemporaryDirectory(prefix=".signing-", dir=artifact_root) as staging:
                staged = Path(staging) / METADATA_DIRECTORY
                shutil.copytree(metadata, staged)
                staged.rename(root / METADATA_DIRECTORY)
            result["details"]["operation"] = "signed_and_verified"
            return result
    except ArtifactRejected as exc:
        return _evidence(run_id, False, {"rejection_reason": str(exc), "signature_status": "not_verified"})
    except OSError as exc:
        raise SigningVerificationError("Signed artifact metadata could not be safely stored.") from exc

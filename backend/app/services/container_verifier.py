"""Assemble a final Python image from a signed wheel, then scan its exact bytes.

No application code or Dockerfile supplied by the target runs during packaging.
Docker uses an operator-provisioned base; Trivy runs offline without a socket.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import tarfile
import uuid
import zipfile

from app.services.build_verifier import BuildConfig, BuildVerificationError, _capture_stream
from app.services.signing_verifier import (TrustConfig, verify_signed_build, _canonical, _digest,
    _json_file, _relative, _no_links, _key_bytes, _Cosign, get_signing_config, COSIGN_VERSION,
    ArtifactRejected, METADATA_DIRECTORY, SigningVerificationError)
from app.services.policy_service import PolicyConfig


TRIVY_VERSION = "0.77.0"
ALL_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
IMAGE_MANIFEST = "image-manifest.json"
IMAGE_SIGNATURE = "image-manifest.signature.sigstore.json"
IMAGE_MANIFEST_TYPES = {"application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.v2+json"}


class ContainerVerificationError(RuntimeError):
    pass


@dataclass(frozen=True)
class ContainerConfig:
    runtime_base: str
    scanner_image: str
    cache_dir: Path
    output_root: Path
    command: tuple[str, ...] = ("python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000")
    minimum_severity: str = "HIGH"
    timeout_seconds: int = 600
    max_db_age_hours: int = 72
    image_signing_enabled: bool = False

    def __post_init__(self):
        # Reuse the existing immutable-reference validation (no tags or flags).
        BuildConfig(self.runtime_base, self.output_root)
        BuildConfig(self.scanner_image, self.output_root)
        PolicyConfig(minimum_severity=self.minimum_severity)
        if not self.cache_dir.is_absolute() or not self.output_root.is_absolute():
            raise ContainerVerificationError("Image output and scanner cache must be absolute paths.")
        if (type(self.image_signing_enabled) is not bool or not self.command or not all(isinstance(a, str) and a and '\x00' not in a for a in self.command)
                or not 1 <= self.timeout_seconds <= 1800 or not 1 <= self.max_db_age_hours <= 168):
            raise ContainerVerificationError("Invalid container configuration.")


def get_container_config() -> ContainerConfig | None:
    enabled = os.environ.get("SECURESPHERE_CONTAINER_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise ContainerVerificationError("SECURESPHERE_CONTAINER_ENABLED must be true or false.")
    if enabled == "false":
        return None
    try:
        image_signing = os.environ.get("SECURESPHERE_IMAGE_SIGNING_ENABLED", "false").lower()
        if image_signing not in {"true", "false"}:
            raise ContainerVerificationError("SECURESPHERE_IMAGE_SIGNING_ENABLED must be true or false.")
        command = json.loads(os.environ.get("SECURESPHERE_CONTAINER_COMMAND", json.dumps(ContainerConfig.command)))
        if not isinstance(command, list):
            raise ValueError("not an argument array")
        return ContainerConfig(os.environ.get("SECURESPHERE_RUNTIME_BASE", ""),
            os.environ.get("SECURESPHERE_TRIVY_IMAGE", ""), Path(os.environ.get("SECURESPHERE_TRIVY_CACHE", "")),
            Path(os.environ.get("SECURESPHERE_IMAGE_OUTPUT_ROOT", "")), tuple(command),
            os.environ.get("SECURESPHERE_CONTAINER_MIN_SEVERITY", "HIGH").upper(),
            image_signing_enabled=image_signing == "true")
    except (ValueError, TypeError) as exc:
        raise ContainerVerificationError("Invalid container configuration.") from exc


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _database_identity(config: ContainerConfig):
    _no_links(config.cache_dir)
    metadata = _json_file(config.cache_dir / "db/metadata.json")
    path = config.cache_dir / "db/trivy.db"
    _no_links(path)
    if metadata.get("Version") != 2 or not path.is_file() or path.stat().st_size == 0:
        raise ContainerVerificationError("Trivy vulnerability database is missing or unsupported.")
    try:
        updated = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - updated).total_seconds()
        if not -300 <= age <= config.max_db_age_hours * 3600:
            raise ValueError("stale/future DB")
    except (KeyError, TypeError, ValueError) as exc:
        raise ContainerVerificationError("Trivy database freshness could not be verified.") from exc
    return {"metadata": metadata, "database_sha256": _file_digest(path)}


def _unpack_wheel(wheel: Path, destination: Path):
    """Support pure Python wheels only; never install/import target code on host."""
    total, seen, wheel_metadata = 0, set(), []
    with zipfile.ZipFile(wheel) as archive:
        for index, entry in enumerate(archive.infolist()):
            if index >= 10000:
                raise ContainerVerificationError("Wheel contains too many entries.")
            relative = _relative(entry.filename.rstrip("/"))
            name = relative.as_posix()
            mode = entry.external_attr >> 16
            if (stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR} or entry.flag_bits & 1
                    or name.casefold() in seen or any(p.endswith('.data') for p in relative.parts)
                    or relative.suffix.lower() in {".pth", ".so", ".pyd", ".dll"}):
                raise ContainerVerificationError("Unsupported or unsafe wheel entry.")
            seen.add(name.casefold())
            if entry.is_dir():
                continue
            total += entry.file_size
            if total > 256 * 1024 * 1024:
                raise ContainerVerificationError("Unpacked wheel exceeds 256 MiB.")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(entry) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output, 65536)
            target.chmod(0o644)
            if name.endswith(".dist-info/WHEEL"):
                wheel_metadata.append(target.read_text(encoding="utf-8"))
    if len(wheel_metadata) != 1 or "Root-Is-Purelib: true" not in wheel_metadata[0] or "Tag: py3-none-any" not in wheel_metadata[0]:
        raise ContainerVerificationError("A pure Python py3-none-any wheel is required.")


def _parse_report(report: dict, image_id: str, minimum_severity: str) -> tuple[dict, list, int]:
    if (not isinstance(report, dict) or report.get("SchemaVersion") != 2
            or report.get("ArtifactType") != "container_image"
            or report.get("Metadata", {}).get("ImageID") != image_id
            or not isinstance(report.get("Results"), list) or not report["Results"]):
        raise ContainerVerificationError("Trivy report is incomplete or describes a different image.")
    counts, findings, packages = dict.fromkeys(ALL_SEVERITIES, 0), [], 0
    for result in report["Results"]:
        if not isinstance(result, dict) or result.get("Class") not in {"os-pkgs", "lang-pkgs"}:
            raise ContainerVerificationError("Unsupported Trivy result schema.")
        inventory = result.get("Packages", [])
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(inventory, list) or not isinstance(vulnerabilities, list):
            raise ContainerVerificationError("Invalid Trivy package/vulnerability inventory.")
        if not all(isinstance(p, dict) and isinstance(p.get("Name"), str) and p["Name"]
                   and isinstance(p.get("Version"), str) and p["Version"] for p in inventory):
            raise ContainerVerificationError("Trivy package inventory is incomplete.")
        packages += len(inventory)
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ContainerVerificationError("Invalid Trivy vulnerability record.")
            severity = vulnerability.get("Severity", "UNKNOWN")
            if severity not in ALL_SEVERITIES or not all(isinstance(vulnerability.get(k), str) and vulnerability[k]
                    for k in ("VulnerabilityID", "PkgName", "InstalledVersion")):
                raise ContainerVerificationError("Invalid Trivy vulnerability record.")
            counts[severity] += 1
            if len(findings) < 500:
                findings.append({key: vulnerability.get(key, "") for key in
                                 ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")})
    if packages == 0:
        raise ContainerVerificationError("Image scan did not produce an independent package inventory.")
    blocked = set(PolicyConfig(minimum_severity=minimum_severity).blocked_severities) | {"UNKNOWN"}
    return counts, findings, sum(counts[s] for s in blocked)


def _archive_manifest(archive: Path):
    """Return the exact OCI manifest bytes bound to Docker's exported config."""
    with tarfile.open(archive, "r:") as bundle:
        def read(name):
            _relative(name)
            member = bundle.getmember(name)
            if not member.isfile() or not 0 < member.size <= 1024 * 1024:
                raise ContainerVerificationError("Invalid exported image metadata.")
            return bundle.extractfile(member).read()
        manifests = json.loads(read("manifest.json"))
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ContainerVerificationError("A single-platform final image is required.")
        config_bytes = read(manifests[0]["Config"])
        config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        found = {}
        def visit(descriptor, depth=0):
            if depth > 4 or not re.fullmatch(r"sha256:[a-f0-9]{64}", descriptor["digest"]):
                raise ContainerVerificationError("Invalid OCI image descriptor.")
            data = read("blobs/sha256/" + descriptor["digest"][7:])
            if "sha256:" + hashlib.sha256(data).hexdigest() != descriptor["digest"]:
                raise ContainerVerificationError("OCI manifest digest mismatch.")
            document = json.loads(data)
            if document.get("config", {}).get("digest") == config_digest:
                if document.get("mediaType") not in IMAGE_MANIFEST_TYPES or document.get("schemaVersion") != 2:
                    raise ContainerVerificationError("Unsupported final image manifest schema.")
                found[descriptor["digest"]] = data
            children = document.get("manifests", [])
            if len(children) > 10:
                raise ContainerVerificationError("Unsupported image index.")
            for child in children:
                visit(child, depth + 1)
        if "index.json" in bundle.getnames():
            for descriptor in json.loads(read("index.json"))["manifests"]:
                visit(descriptor)
        if len(found) > 1:
            raise ContainerVerificationError("Ambiguous OCI image identity.")
        manifest_digest = next(iter(found), None)
        return config_digest, manifest_digest, found.get(manifest_digest)


def _archive_identity(archive: Path):
    """Distinguish Docker's local index ID from the image configuration digest."""
    config_digest, manifest_digest, _ = _archive_manifest(archive)
    return config_digest, manifest_digest


def verify_image_manifest_signature(directory: Path, *, trust: TrustConfig,
                                    expected_manifest_digest: str, expected_config_digest: str) -> dict:
    """Verify a local detached OCI manifest signature using configured trust only.

    This is public-key-only offline blob verification, not a registry signature,
    keyless identity, transparency-log proof or permission to deploy an image.
    """
    if not all(isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
               for value in (expected_manifest_digest, expected_config_digest)):
        raise ArtifactRejected("invalid_image_signature_identity")
    public_key = _key_bytes(trust.public_key, (directory,))
    manifest, manifest_bytes = _json_file(directory / IMAGE_MANIFEST, with_bytes=True)
    if "sha256:" + hashlib.sha256(manifest_bytes).hexdigest() != expected_manifest_digest:
        raise ArtifactRejected("image_manifest_digest_mismatch")
    if (not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2
            or manifest.get("mediaType") not in IMAGE_MANIFEST_TYPES
            or manifest.get("config", {}).get("digest") != expected_config_digest
            or not isinstance(manifest.get("layers"), list)):
        raise ArtifactRejected("image_manifest_binding_mismatch")
    _, signature_bytes = _json_file(directory / IMAGE_SIGNATURE, with_bytes=True)
    with tempfile.TemporaryDirectory(prefix="securesphere-image-verify-") as temporary:
        workspace = Path(temporary)
        pub, subject, bundle = workspace / "trusted.pub", workspace / IMAGE_MANIFEST, workspace / IMAGE_SIGNATURE
        pub.write_bytes(public_key);subject.write_bytes(manifest_bytes);bundle.write_bytes(signature_bytes)
        runner = _Cosign(trust, workspace)
        runner.run("verify-blob", "--key", str(pub), "--bundle", str(bundle),
                   "--insecure-ignore-tlog=true", str(subject))
        if ((directory / IMAGE_MANIFEST).read_bytes() != manifest_bytes
                or (directory / IMAGE_SIGNATURE).read_bytes() != signature_bytes):
            raise ArtifactRejected("image_signature_changed_during_verification")
    return {"status": "verified", "scope": "detached_local_oci_manifest",
        "subject": {"name": IMAGE_MANIFEST, "media_type": manifest["mediaType"],
                    "digest": expected_manifest_digest, "config_digest": expected_config_digest},
        "signature_bundle": IMAGE_SIGNATURE, "signature_bundle_sha256": hashlib.sha256(signature_bytes).hexdigest(),
        "trusted_public_key_file_sha256": hashlib.sha256(public_key).hexdigest(),
        "tool_name": "cosign", "tool_version": COSIGN_VERSION, "trust_mode": "operator_public_key",
        "registry_signature_verified": False, "keyless_identity_verified": False, "transparency_log_verified": False}


def _sign_image_manifest(archive: Path, output: Path, *, trust: TrustConfig,
                         expected_manifest_digest: str, expected_config_digest: str,
                         artifact_directory: Path) -> dict:
    """Sign the exported manifest, then independently verify with supplied trust."""
    signing = get_signing_config()
    if signing is None:
        raise SigningVerificationError("Final image signing requires an enabled operator signing key.")
    config_digest, manifest_digest, manifest_bytes = _archive_manifest(archive)
    if (not manifest_bytes or manifest_digest != expected_manifest_digest
            or config_digest != expected_config_digest):
        raise ArtifactRejected("final_oci_manifest_unavailable_or_changed")
    private_key = _key_bytes(signing.private_key, (artifact_directory, output))
    with tempfile.TemporaryDirectory(prefix="securesphere-image-sign-") as temporary:
        workspace = Path(temporary)
        key, subject, bundle = workspace / "signer.key", workspace / IMAGE_MANIFEST, workspace / IMAGE_SIGNATURE
        key.write_bytes(private_key);key.chmod(0o600);subject.write_bytes(manifest_bytes)
        runner = _Cosign(trust, workspace)
        runner.run("sign-blob", "--yes", "--key", str(key), "--signing-config", str(runner.offline),
                   "--bundle", str(bundle), str(subject), signing=True)
        # Freeze only public signature metadata; private keys never enter image output.
        _, signature_bytes = _json_file(bundle, with_bytes=True)
        (output / IMAGE_MANIFEST).write_bytes(manifest_bytes)
        (output / IMAGE_SIGNATURE).write_bytes(signature_bytes)
    return verify_image_manifest_signature(output, trust=trust,
        expected_manifest_digest=manifest_digest, expected_config_digest=config_digest)


def verify_container_release(release: Path, *, trust: TrustConfig, expected_run_id: str,
                             expected_commit: str, config: ContainerConfig, signing_evidence: dict | None = None) -> dict:
    """Reverify signatures, package verified code, export and scan one immutable image."""
    signed = verify_signed_build(release, config=trust, expected_run_id=expected_run_id, expected_commit=expected_commit)
    if signed["status"] != "pass":
        raise ContainerVerificationError("Container packaging requires verified artifact signatures.")
    if signing_evidence is not None and (signing_evidence.get("pipeline_run_id") != expected_run_id
            or signing_evidence.get("status") != "pass"
            or signing_evidence.get("details", {}).get("build_evidence_sha256") != signed["details"]["build_evidence_sha256"]):
        raise ContainerVerificationError("Signing evidence does not match the verified build.")
    artifacts = signed["details"]["artifacts"]
    if len(artifacts) != 1 or not artifacts[0]["path"].endswith(".whl"):
        raise ContainerVerificationError("Container packaging currently requires exactly one pure Python wheel.")
    if config.output_root.resolve().is_relative_to(release.resolve()) or release.resolve().is_relative_to(config.output_root.resolve()):
        raise ContainerVerificationError("Image storage must be separate from signed artifact storage.")
    try:
        database = _database_identity(config)
    except (SigningVerificationError, OSError, TypeError, ValueError) as exc:
        raise ContainerVerificationError("Trivy database is unavailable or invalid.") from exc
    docker = shutil.which("docker")
    if not docker:
        raise ContainerVerificationError("Docker is required on the trusted container controller.")
    config.output_root.mkdir(parents=True, exist_ok=True)
    _no_links(config.output_root)
    token = uuid.uuid4().hex
    base_tag, tag, scanner_name = f"securesphere-base-{token}:trusted", f"securesphere-image-{token}:candidate", f"securesphere-trivy-{token}"
    created_tags = []
    def call(*args):
        process = subprocess.run([docker, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=config.timeout_seconds, check=False)
        if process.returncode:
            raise ContainerVerificationError("A Docker packaging operation failed.")
    def inspect(reference, workspace):
        path = workspace / "inspect.json"
        if _capture_stream([docker, "image", "inspect", reference], path, 30, 1024 * 1024):
            raise ContainerVerificationError("Required pinned image is not available locally.")
        values = _json_file(path)
        if not isinstance(values, list) or len(values) != 1:
            raise ContainerVerificationError("Invalid image inspection result.")
        return values[0]
    try:
        with tempfile.TemporaryDirectory(prefix=".image-", dir=config.output_root) as temporary:
            workspace = Path(temporary)
            workspace.chmod(0o755)
            base = inspect(config.runtime_base, workspace)
            if base.get("Os") != "linux" or base.get("Size", 0) > 1536 * 1024 * 1024:
                raise ContainerVerificationError("A Linux runtime base below 1.5 GiB is required.")
            if base.get("Config", {}).get("OnBuild"):
                raise ContainerVerificationError("Runtime bases with ONBUILD instructions are not supported.")
            context = workspace / "context"
            context.mkdir()
            wheel = context / "package.whl"
            shutil.copyfile(release / _relative(artifacts[0]["path"]), wheel)
            if _file_digest(wheel) != artifacts[0]["sha256"]:
                raise ContainerVerificationError("Signed artifact changed during image assembly.")
            _unpack_wheel(wheel, context / "python")
            call("image", "tag", config.runtime_base, base_tag)
            created_tags.append(base_tag)
            dockerfile = (f"FROM {base_tag}\nCOPY python/ /opt/securesphere/python/\n"
                          "COPY package.whl /opt/securesphere/release/package.whl\n"
                          "ENV PYTHONPATH=/opt/securesphere/python PYTHONDONTWRITEBYTECODE=1\n"
                          "WORKDIR /opt/securesphere/python\nUSER 10001:10001\n"
                          f"ENTRYPOINT {json.dumps(config.command)}\nCMD []\n")
            (context / "Dockerfile").write_text(dockerfile, encoding="utf-8")
            iid = workspace / "image.id"
            call("build", "--pull=false", "--network=none", "--no-cache", "--provenance=false", "--quiet", "--tag", tag,
                 "--iidfile", str(iid), str(context))
            created_tags.append(tag)
            image_id = iid.read_text().strip()
            if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
                raise ContainerVerificationError("Invalid final image identity.")
            final = inspect(image_id, workspace)
            if final["RootFS"]["Layers"][:len(base["RootFS"]["Layers"])] != base["RootFS"]["Layers"]:
                raise ContainerVerificationError("Final image does not descend from the pinned base.")
            output = workspace / "output"
            output.mkdir()
            archive = output / "image.tar"
            call("image", "save", "--output", str(archive), image_id)
            if not 1 <= archive.stat().st_size <= 2 * 1024 * 1024 * 1024:
                raise ContainerVerificationError("Exported image exceeds the supported size limit.")
            archive.chmod(0o644)
            config_digest, manifest_digest = _archive_identity(archive)
            archive_digest = _file_digest(archive)
            (output / "trivy.yaml").write_text("{}\n")
            (output / "empty.ignore").write_text("")
            version_path = workspace / "trivy-version.json"
            version_command = [docker, "run", "--name", scanner_name + "-version", "--pull=never", "--network=none",
                               "--entrypoint", "trivy", config.scanner_image, "--version", "--format", "json"]
            try:
                if _capture_stream(version_command, version_path, 30, 65536) or _json_file(version_path).get("Version") != TRIVY_VERSION:
                    raise ContainerVerificationError("Trivy version must be " + TRIVY_VERSION + ".")
            finally:
                call("rm", "-f", scanner_name + "-version")
            report_path = output / "trivy-report.json"
            command = [docker, "run", "--name", scanner_name, "--pull=never", "--network=none", "--read-only",
                "--user", "10001:10001", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--memory=1g", "--cpus=1", "--pids-limit=128", "--log-driver=none",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m,mode=1777",
                "--mount", f"type=bind,source={output},target=/scan,readonly",
                "--mount", f"type=bind,source={config.cache_dir},target=/cache,readonly",
                "--entrypoint", "trivy", config.scanner_image, "image", "--input", "/scan/image.tar",
                "--config", "/scan/trivy.yaml", "--ignorefile", "/scan/empty.ignore", "--cache-dir", "/cache",
                "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                "--scanners", "vuln", "--list-all-pkgs", "--disable-telemetry", "--skip-version-check", "--format", "json", "--quiet"]
            try:
                if _capture_stream(command, report_path, config.timeout_seconds, 32 * 1024 * 1024):
                    raise ContainerVerificationError("Trivy image scan failed.")
            finally:
                call("rm", "-f", scanner_name)
            # The report may exceed the smaller signing-metadata JSON limit.
            report = json.loads(report_path.read_bytes())
            counts, findings, blocked = _parse_report(report, config_digest, config.minimum_severity)
            if _database_identity(config) != database:
                raise ContainerVerificationError("Trivy database changed during verification.")
            if _file_digest(archive) != archive_digest:
                raise ContainerVerificationError("Image archive changed while being scanned.")
            image_signature = {"status": "not_requested", "scope": "detached_local_oci_manifest"}
            if config.image_signing_enabled:
                if blocked:
                    image_signature["status"] = "not_signed_blocking_findings"
                else:
                    image_signature = _sign_image_manifest(archive, output, trust=trust,
                        expected_manifest_digest=manifest_digest, expected_config_digest=config_digest,
                        artifact_directory=release)
                    if _file_digest(archive) != archive_digest:
                        raise ContainerVerificationError("Image archive changed during final manifest signing.")
            profile = {"runtime_base": config.runtime_base, "runtime_base_id": base["Id"],
                       "command": list(config.command), "template_sha256": hashlib.sha256(dockerfile.encode()).hexdigest()}
            evidence = {"evidence_id": f"container-{uuid.uuid4().hex[:12]}", "pipeline_run_id": expected_run_id,
                "stage": "container", "status": "fail" if blocked else "pass", "tool_name": "trivy",
                "tool_version": TRIVY_VERSION, "findings_count": sum(counts.values()),
                "summary": f"Final image scan found {sum(counts.values())} vulnerabilities; {blocked} meet the blocking threshold.",
                "policy_decision": "not_evaluated", "checked_at": datetime.now(timezone.utc).isoformat(),
                "details": {"commit_hash": expected_commit, "artifact_binding_verified": True,
                    "artifact_sha256": artifacts[0]["sha256"], "build_evidence_sha256": signed["details"]["build_evidence_sha256"],
                    "signature_evidence_sha256": _digest(signing_evidence or signed), "signature_verification": signed,
                    "image_id": final["Id"], "image_config_digest": config_digest, "image_manifest_digest": manifest_digest,
                    "image_archive_sha256": archive_digest, "base_image_id": base["Id"],
                    "base_repo_digests": base.get("RepoDigests", []), "packaging_profile": profile,
                    "severity_counts": counts, "blocking_findings": blocked, "minimum_severity": config.minimum_severity,
                    "findings": findings, "findings_truncated": sum(counts.values()) > len(findings),
                    "report_sha256": _file_digest(report_path), "vulnerability_database": database,
                    "image_directory": "", "image_signed": image_signature["status"] == "verified",
                    "image_signature_required": config.image_signing_enabled, "image_signature": image_signature}}
            evidence["details"]["image_directory"] = expected_run_id + "/" + evidence["evidence_id"]
            (output / "trivy.yaml").unlink()
            (output / "empty.ignore").unlink()
            (output / "container-evidence.json").write_bytes(_canonical(evidence))
            parent = config.output_root / expected_run_id
            _no_links(parent)
            parent.mkdir(exist_ok=True)
            destination = parent / evidence["evidence_id"]
            if destination.exists():
                raise ContainerVerificationError("Image output for this run already exists.")
            output.rename(destination)
            return evidence
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile,
            BuildVerificationError, SigningVerificationError, tarfile.TarError) as exc:
        raise ContainerVerificationError("Final image verification could not complete safely.") from exc
    finally:
        for image_tag in reversed(created_tags):
            call("image", "rm", image_tag)

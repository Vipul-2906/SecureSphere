import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from importlib.metadata import distributions
from packaging.requirements import Requirement, InvalidRequirement

from datetime import datetime, timezone
from pathlib import Path


class SBOMVerificationError(RuntimeError):
    """Raised when SBOM generation or structural validation cannot complete."""


def _validate_installed_inventory(expected: dict[str, str], site_packages: Path) -> dict:
    """Read distribution metadata without importing or executing target code."""
    if not site_packages.is_dir():
        raise SBOMVerificationError("The independent installed inventory directory does not exist.")
    actual = {}
    for dist in distributions(path=[str(site_packages)]):
        name = dist.metadata.get("Name")
        if not name or not dist.version:
            raise SBOMVerificationError("Installed inventory has invalid distribution metadata.")
        normalized = _normalize_package_name(name)
        if normalized in actual:
            raise SBOMVerificationError("Installed inventory contains duplicate distributions.")
        actual[normalized] = dist.version
    if not actual:
        raise SBOMVerificationError("The independent installed inventory is empty.")
    missing = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected))
    mismatched = sorted(name for name in expected.keys() & actual.keys() if expected[name] != actual[name])
    return {
        "missing_installed_packages": missing,
        "unlisted_installed_packages": unexpected,
        "installed_version_mismatches": mismatched,
        "inventory_sha256": hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest(),
        "method": "distribution_metadata_without_importing_target_code",
        "scope_limit": (
            "Compares the supplied installed distribution metadata with the lockfile. "
            "This is not an independent dependency resolution or exhaustive whole-image parity check."
        ),
        "findings_count": len(missing) + len(unexpected) + len(mismatched),
    }


def _normalize_package_name(name: str) -> str:
    """Apply Python package-name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_pinned_requirements(lockfile: Path, _seen=None, _root=None, _files=None) -> dict[str, str]:
    """Read a lockfile containing exact name==version pins."""
    expected = {}
    if lockfile.is_symlink():
        raise SBOMVerificationError("Requirements symlinks are not supported.")
    lockfile = lockfile.resolve()
    root = _root or lockfile.parent
    seen = set() if _seen is None else _seen
    if not lockfile.is_relative_to(root) or lockfile in seen:
        raise SBOMVerificationError("Unsafe or cyclic requirements include.")
    seen.add(lockfile)
    if _files is not None:
        _files.add(lockfile)

    try:
        lines = lockfile.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    except (OSError, UnicodeError) as exc:
        raise SBOMVerificationError(
            "The dependency lockfile could not be read."
        ) from exc

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if line.startswith(("-r ", "--requirement ", "--requirement=")):
            include = re.split(r"\s+|=", line, maxsplit=1)[1].strip()
            nested = _parse_pinned_requirements(lockfile.parent / include, seen, root, _files)
            if set(nested) & set(expected):
                raise SBOMVerificationError("The dependency lockfile contains a duplicate package.")
            expected.update(nested)
            continue
        line = re.sub(r"\s+#.*$", "", line)
        line = re.sub(r"\s+--hash=sha256:[0-9a-fA-F]{64}(?=\s|$)", "", line)
        try:
            requirement = Requirement(line)
        except InvalidRequirement as exc:
            raise SBOMVerificationError("The dependency lockfile contains an unsupported entry.") from exc
        pins = list(requirement.specifier)
        if requirement.url or len(pins) != 1 or pins[0].operator != "==" or "*" in pins[0].version:
            raise SBOMVerificationError(
                f"The dependency lockfile contains an unsupported entry "
                f"at line {line_number}."
            )

        if requirement.marker and not requirement.marker.evaluate():
            continue
        name = _normalize_package_name(requirement.name)
        version = pins[0].version

        if name in expected:
            raise SBOMVerificationError(
                "The dependency lockfile contains a duplicate package."
            )

        expected[name] = version

    if not expected:
        raise SBOMVerificationError(
            "The dependency lockfile contains no pinned packages."
        )

    seen.remove(lockfile)
    return expected


def _run_command(
    command: list[str],
    timeout: int,
    cache_dir: Path | None = None,
) -> subprocess.CompletedProcess:
    """Run Syft with bounded Go memory and parallelism."""
    env = os.environ.copy()
    env["GOMEMLIMIT"] = "256MiB"
    env["GOMAXPROCS"] = "1"
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        env["SYFT_CACHE_DIR"] = str(cache_dir)

    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise SBOMVerificationError(
            "Syft SBOM generation timed out."
        ) from exc
    except OSError as exc:
        raise SBOMVerificationError(
            "Syft could not be started."
        ) from exc


def _get_syft_version(executable: str) -> str:
    result = _run_command([executable, "version"], timeout=10)

    if result.returncode != 0:
        raise SBOMVerificationError(
            "Syft version verification failed."
        )

    output = f"{result.stdout}\n{result.stderr}"
    match = re.search(r"(?m)^Version:\s*(\S+)\s*$", output)

    if not match:
        raise SBOMVerificationError(
            "Syft returned an invalid version response."
        )

    return match.group(1)


def _validate_bom(
    bom: dict,
    expected: dict[str, str],
    lockfile_sha256: str,
    lockfile_name: str,
) -> dict:
    """Validate CycloneDX structure, package parity and source digest."""
    if bom.get("bomFormat") != "CycloneDX":
        raise SBOMVerificationError(
            "Syft did not return a CycloneDX document."
        )

    spec_version = bom.get("specVersion")
    if not isinstance(spec_version, str) or not spec_version:
        raise SBOMVerificationError(
            "The CycloneDX document has no specification version."
        )

    components = bom.get("components")
    if not isinstance(components, list):
        raise SBOMVerificationError(
            "The CycloneDX document has an invalid component list."
        )

    if any(not isinstance(component, dict) for component in components):
        raise SBOMVerificationError("The CycloneDX document has an invalid component.")
    libraries = [
        component
        for component in components
        if isinstance(component, dict)
        and component.get("type") == "library"
    ]
    file_components = [
        component
        for component in components
        if isinstance(component, dict)
        and component.get("type") == "file"
    ]

    actual = {}
    for component in libraries:
        name = component.get("name")
        version = component.get("version")

        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            raise SBOMVerificationError(
                "A CycloneDX library component has invalid package metadata."
            )

        normalized_name = _normalize_package_name(name)
        if normalized_name in actual:
            raise SBOMVerificationError(
                "The CycloneDX document contains duplicate library components."
            )

        actual[normalized_name] = version

    missing = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected))
    mismatched = [
        {
            "package": name,
            "expected_version": expected[name],
            "actual_version": actual[name],
        }
        for name in sorted(set(expected) & set(actual))
        if expected[name] != actual[name]
    ]

    source_file_present = any(
        isinstance(component.get("name"), str)
        and Path(component["name"]).name == lockfile_name
        for component in file_components
    )

    if not source_file_present:
        raise SBOMVerificationError(
            "The CycloneDX document does not identify the configured lockfile."
        )

    metadata = bom.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise SBOMVerificationError("The CycloneDX metadata is invalid.")
    metadata_component = metadata.get("component") or {}
    metadata_component_matches = (
        isinstance(metadata_component, dict)
        and metadata_component.get("type") == "file"
        and isinstance(metadata_component.get("name"), str)
        and Path(metadata_component["name"]).name == lockfile_name
    )
    metadata_digest = (
        metadata_component.get("version")
        if isinstance(metadata_component, dict)
        else None
    )

    digest_matches = (
        metadata_component_matches
        and metadata_digest == f"sha256:{lockfile_sha256}"
    )

    discrepancy_count = (
        len(missing)
        + len(unexpected)
        + len(mismatched)
        + (0 if digest_matches else 1)
    )

    return {
        "spec_version": spec_version,
        "library_components": len(libraries),
        "file_components": len(file_components),
        "expected_packages": len(expected),
        "missing_packages": missing,
        "unexpected_packages": unexpected,
        "version_mismatches": mismatched,
        "metadata_component_matches": metadata_component_matches,
        "lockfile_digest_matches": digest_matches,
        "source_file_component_present": source_file_present,
        "findings_count": discrepancy_count,
    }


def _validate_spdx(bom: dict, expected: dict[str, str], source_sha256: str, source_name: str) -> dict:
    """Validate the native Syft SPDX 2.3 package/file graph against the same input."""
    if (bom.get("spdxVersion") != "SPDX-2.3" or bom.get("dataLicense") != "CC0-1.0"
            or bom.get("SPDXID") != "SPDXRef-DOCUMENT" or bom.get("name") != source_name
            or not isinstance(bom.get("documentNamespace"), str) or not bom["documentNamespace"].strip()):
        raise SBOMVerificationError("Syft returned an invalid SPDX document header.")
    creation = bom.get("creationInfo")
    if (not isinstance(creation, dict) or not isinstance(creation.get("created"), str)
            or not creation["created"].strip() or not isinstance(creation.get("creators"), list)
            or not creation["creators"]
            or any(not isinstance(item, str) or not item.strip() for item in creation["creators"])):
        raise SBOMVerificationError("The SPDX creation information is invalid.")
    packages, files, relationships = (bom.get(key) for key in ("packages", "files", "relationships"))
    if (not isinstance(packages, list) or not isinstance(files, list)
            or not isinstance(relationships, list)):
        raise SBOMVerificationError("The SPDX package, file or relationship list is invalid.")
    identities = {"SPDXRef-DOCUMENT"}
    for item in packages + files:
        if (not isinstance(item, dict) or not isinstance(item.get("SPDXID"), str)
                or not re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", item["SPDXID"])
                or item["SPDXID"] in identities):
            raise SBOMVerificationError("The SPDX document contains an invalid or duplicate element identity.")
        identities.add(item["SPDXID"])
    edges = set()
    for edge in relationships:
        if (not isinstance(edge, dict) or not isinstance(edge.get("spdxElementId"), str)
                or not isinstance(edge.get("relatedSpdxElement"), str) or edge["spdxElementId"] not in identities
                or edge["relatedSpdxElement"] not in identities
                or not isinstance(edge.get("relationshipType"), str) or not edge["relationshipType"]):
            raise SBOMVerificationError("The SPDX document contains an invalid relationship.")
        edges.add((edge["spdxElementId"], edge["relationshipType"], edge["relatedSpdxElement"]))
    roots = [item for item in packages if item.get("primaryPackagePurpose") == "FILE"]
    sources = [item for item in files if isinstance(item.get("fileName"), str)
               and Path(item["fileName"]).name == source_name]
    if len(roots) != 1 or roots[0].get("name") != source_name or len(sources) != 1:
        raise SBOMVerificationError("The SPDX document does not identify the configured lockfile.")
    root, source = roots[0], sources[0]
    if (("SPDXRef-DOCUMENT", "DESCRIBES", root["SPDXID"]) not in edges
            or (root["SPDXID"], "DESCRIBES", source["SPDXID"]) not in edges):
        raise SBOMVerificationError("The SPDX document does not link the configured lockfile.")

    def source_checksum(item):
        checksums = item.get("checksums")
        if not isinstance(checksums, list) or any(not isinstance(entry, dict) for entry in checksums):
            raise SBOMVerificationError("The SPDX source checksums are invalid.")
        sha256 = [entry.get("checksumValue") for entry in checksums if entry.get("algorithm") == "SHA256"]
        if len(sha256) != 1 or not isinstance(sha256[0], str) or not re.fullmatch(r"[a-fA-F0-9]{64}", sha256[0]):
            raise SBOMVerificationError("The SPDX source SHA256 checksum is invalid.")
        return sha256[0].lower()

    root_checksum, file_checksum = source_checksum(root), source_checksum(source)
    digest_matches = (root_checksum == source_sha256 and file_checksum == source_sha256
                      and root.get("versionInfo") == f"sha256:{source_sha256}")
    actual = {}
    for package in packages:
        if package is root:
            continue
        name, version = package.get("name"), package.get("versionInfo")
        if (not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip()
                or (root["SPDXID"], "CONTAINS", package["SPDXID"]) not in edges):
            raise SBOMVerificationError("An SPDX package has invalid metadata or source linkage.")
        normalized = _normalize_package_name(name)
        if normalized in actual:
            raise SBOMVerificationError("The SPDX document contains duplicate packages.")
        actual[normalized] = version
    missing, unexpected = sorted(expected.keys() - actual.keys()), sorted(actual.keys() - expected.keys())
    mismatched = [{"package": name, "expected_version": expected[name], "actual_version": actual[name]}
                  for name in sorted(expected.keys() & actual.keys()) if expected[name] != actual[name]]
    return {
        "spec_version": bom["spdxVersion"], "library_components": len(actual), "file_components": len(files),
        "expected_packages": len(expected), "missing_packages": missing, "unexpected_packages": unexpected,
        "version_mismatches": mismatched, "lockfile_digest_matches": digest_matches,
        "source_file_component_present": True,
        "findings_count": len(missing) + len(unexpected) + len(mismatched) + (not digest_matches),
    }


def _format_discrepancies(*validations: dict) -> int:
    """Count the same package/source discrepancy once across both serializations."""
    findings = set()
    for validation in validations:
        findings.update(("missing", name) for name in validation["missing_packages"])
        findings.update(("unexpected", name) for name in validation["unexpected_packages"])
        findings.update(("version", item["package"], item["expected_version"], item["actual_version"])
                        for item in validation["version_mismatches"])
        if not validation["lockfile_digest_matches"]:
            findings.add(("source_digest",))
    return len(findings)


def verify_dependency_sbom(
    lockfile_path: Path,
    syft_path: str | None = None,
    pipeline_run_id: str | None = None,
) -> dict:
    """
    Generate CycloneDX and SPDX SBOMs from a pinned requirements lockfile
    and validate its package inventory and source-file digest.
    """
    lockfile = Path(lockfile_path).expanduser().resolve()

    if not lockfile.is_file():
        raise SBOMVerificationError(
            "The configured dependency lockfile does not exist."
        )

    expected = _parse_pinned_requirements(lockfile)
    lockfile_bytes = lockfile.read_bytes()
    lockfile_sha256 = hashlib.sha256(lockfile_bytes).hexdigest()

    executable = (
        shutil.which(syft_path)
        if syft_path
        else shutil.which("syft")
    )

    if not executable:
        raise SBOMVerificationError(
            "Syft is not installed or is not available on PATH."
        )

    syft_version = _get_syft_version(executable)

    with tempfile.TemporaryDirectory(prefix="securesphere-sbom-") as temp_dir:
        output_path = Path(temp_dir) / "sbom.cdx.json"
        spdx_path = Path(temp_dir) / "sbom.spdx.json"
        # Flatten includes, extras, markers and hash options for Syft without
        # installing or executing any dependency from the target repository.
        scan_input = Path(temp_dir) / lockfile.name
        scan_input.write_text("".join(f"{name}=={version}\n" for name, version in expected.items()), encoding="utf-8")
        scan_input_sha256 = hashlib.sha256(scan_input.read_bytes()).hexdigest()

        command = [
            executable,
            "scan",
            f"file:{scan_input}",
            "--select-catalogers",
            "+python-package-cataloger",
            "--parallelism",
            "1",
            "-o",
            f"cyclonedx-json={output_path}",
            "-o",
            f"spdx-json={spdx_path}",
        ]

        result = _run_command(
            command,
            timeout=180,
            cache_dir=Path(temp_dir) / "syft-cache",
        )

        if result.returncode != 0:
            raise SBOMVerificationError(
                "Syft failed to generate the CycloneDX and SPDX SBOMs."
            )

        if not output_path.is_file() or output_path.stat().st_size == 0:
            raise SBOMVerificationError(
                "Syft did not produce a non-empty CycloneDX document."
            )

        sbom_bytes = output_path.read_bytes()
        try:
            bom = json.loads(sbom_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SBOMVerificationError(
                "Syft returned invalid CycloneDX JSON."
            ) from exc
        if not spdx_path.is_file() or spdx_path.stat().st_size == 0:
            raise SBOMVerificationError("Syft did not produce a non-empty SPDX document.")
        spdx_bytes = spdx_path.read_bytes()
        try:
            spdx_bom = json.loads(spdx_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SBOMVerificationError("Syft returned invalid SPDX JSON.") from exc

    if not isinstance(bom, dict):
        raise SBOMVerificationError(
            "Syft returned an unexpected CycloneDX document."
        )
    if not isinstance(spdx_bom, dict):
        raise SBOMVerificationError("Syft returned an unexpected SPDX document.")

    validation = _validate_bom(
        bom,
        expected,
        scan_input_sha256,
        lockfile.name,
    )
    spdx_validation = _validate_spdx(spdx_bom, expected, scan_input_sha256, lockfile.name)
    validation["findings_count"] = _format_discrepancies(validation, spdx_validation)
    validation["formats_verified"] = validation["findings_count"] == 0

    validation["scope"] = "lockfile_consistency_only"
    validation["independent_inventory_verified"] = False
    inventory_path = os.environ.get("SECURESPHERE_SBOM_SITE_PACKAGES", "").strip()
    if inventory_path:
        inventory = _validate_installed_inventory(expected, Path(inventory_path))
        validation["installed_inventory"] = inventory
        validation["findings_count"] += inventory["findings_count"]
        validation["scope"] = "lockfile_and_installed_inventory"
        validation["independent_inventory_verified"] = inventory["findings_count"] == 0
    status = "fail" if validation["findings_count"] else "warn"
    if not validation["findings_count"] and validation["independent_inventory_verified"]:
        status = "pass"
    evidence_id = f"sbom-{uuid.uuid4().hex[:12]}"
    run_id = pipeline_run_id or f"run-{uuid.uuid4().hex[:12]}"
    sbom_sha256 = hashlib.sha256(sbom_bytes).hexdigest()

    summary = (
        f"Generated CycloneDX {validation['spec_version']} and {spdx_validation['spec_version']} SBOMs; "
        f"validated {validation['library_components']} library component(s); "
        f"{validation['findings_count']} discrepancy(s). "
        + ("Installed inventory matches." if validation["independent_inventory_verified"]
           else "Independent dependency completeness is not verified.")
    )

    return {
        "evidence_id": evidence_id,
        "pipeline_run_id": run_id,
        "stage": "sbom",
        "status": status,
        "tool_name": "syft",
        "findings_count": validation["findings_count"],
        "summary": summary,
        "policy_decision": "not_evaluated",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "details": {
            "lockfile": lockfile.name,
            "lockfile_sha256": lockfile_sha256,
            "normalized_input_sha256": scan_input_sha256,
            "sbom_sha256": sbom_sha256,
            "sbom_format": "cyclonedx-json",
            "spdx_sha256": hashlib.sha256(spdx_bytes).hexdigest(),
            "scanner": {
                "name": "syft",
                "version": syft_version,
            },
            "validation": validation,
            "sbom": bom,
            "spdx_validation": spdx_validation,
            "spdx_sbom": spdx_bom,
        },
    }

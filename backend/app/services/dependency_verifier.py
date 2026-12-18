import json
import shutil
import subprocess
import uuid

from datetime import datetime, timezone
from pathlib import Path


class DependencyVerificationError(RuntimeError):
    """Raised when dependency verification cannot complete safely."""


def _run_command(command: list[str], timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DependencyVerificationError(
            "The OSV-Scanner operation timed out."
        ) from exc
    except OSError as exc:
        raise DependencyVerificationError(
            "OSV-Scanner could not be started."
        ) from exc


def _get_scanner_version(executable: str) -> str:
    result = _run_command([executable, "--version"], timeout=10)

    if result.returncode != 0:
        raise DependencyVerificationError(
            "OSV-Scanner version verification failed."
        )

    version_lines = result.stdout.strip().splitlines()
    prefix = "osv-scanner version:"

    if not version_lines or not version_lines[0].lower().startswith(prefix):
        raise DependencyVerificationError(
            "OSV-Scanner returned an invalid version."
        )

    version = version_lines[0].split(":", 1)[1].strip()
    if not version:
        raise DependencyVerificationError(
            "OSV-Scanner returned an invalid version."
        )

    return version


def _extract_findings(report: dict, lockfile: Path) -> tuple[int, int, list]:
    results = report.get("results")

    if not isinstance(results, list):
        raise DependencyVerificationError(
            "OSV-Scanner returned an invalid results structure."
        )

    expected_path = lockfile.resolve()
    packages_scanned = 0
    findings = []

    for result in results:
        if not isinstance(result, dict):
            raise DependencyVerificationError(
                "OSV-Scanner returned an invalid source entry."
            )

        source = result.get("source", {})
        if not isinstance(source, dict):
            raise DependencyVerificationError(
                "OSV-Scanner returned invalid source metadata."
            )

        if source.get("type") != "lockfile":
            continue

        try:
            reported_path = Path(source.get("path", "")).resolve()
        except (OSError, TypeError, ValueError) as exc:
            raise DependencyVerificationError(
                "OSV-Scanner returned an invalid lockfile path."
            ) from exc

        if reported_path != expected_path:
            continue

        packages = result.get("packages")
        if not isinstance(packages, list):
            raise DependencyVerificationError(
                "OSV-Scanner returned an invalid package list."
            )

        for entry in packages:
            if not isinstance(entry, dict):
                raise DependencyVerificationError(
                    "OSV-Scanner returned an invalid package entry."
                )

            package = entry.get("package")
            if not isinstance(package, dict):
                raise DependencyVerificationError(
                    "OSV-Scanner returned invalid package metadata."
                )

            packages_scanned += 1
            vulnerabilities = entry.get("vulnerabilities", [])
            groups = entry.get("groups", [])

            if not isinstance(vulnerabilities, list) or not isinstance(groups, list):
                raise DependencyVerificationError(
                    "OSV-Scanner returned invalid vulnerability data."
                )

            if vulnerabilities and not groups:
                raise DependencyVerificationError(
                    "Vulnerability results are missing advisory groups."
                )

            for group in groups:
                if not isinstance(group, dict):
                    raise DependencyVerificationError(
                        "OSV-Scanner returned an invalid advisory group."
                    )

                advisory_ids = group.get("ids")
                if (
                    not isinstance(advisory_ids, list)
                    or not advisory_ids
                    or not all(isinstance(item, str) for item in advisory_ids)
                ):
                    raise DependencyVerificationError(
                        "An advisory group has invalid identifiers."
                    )

                findings.append({
                    "package": package.get("name", "unknown"),
                    "version": package.get("version", "unknown"),
                    "ecosystem": package.get("ecosystem", "unknown"),
                    "advisory_ids": sorted(set(advisory_ids)),
                })

    if packages_scanned == 0:
        raise DependencyVerificationError(
            "OSV-Scanner did not return packages for the configured lockfile."
        )

    return packages_scanned, len(findings), findings


def verify_dependency_lockfile(
    lockfile_path: Path,
    scanner_path: str | None = None,
    pipeline_run_id: str | None = None,
) -> dict:
    """Scan one server-configured dependency lockfile with OSV-Scanner."""

    lockfile = Path(lockfile_path).expanduser().resolve()

    if not lockfile.is_file():
        raise DependencyVerificationError(
            "The configured dependency lockfile does not exist."
        )

    executable = (
        shutil.which(scanner_path)
        if scanner_path
        else shutil.which("osv-scanner")
    )

    if not executable:
        raise DependencyVerificationError(
            "OSV-Scanner is not installed or is not available on PATH."
        )

    scanner_version = _get_scanner_version(executable)

    command = [
        executable,
        "scan",
        "source",
        "--lockfile",
        str(lockfile),
        "--format",
        "json",
        "--all-packages",
        "--verbosity",
        "error",
    ]

    result = _run_command(command, timeout=180)

    # OSV-Scanner: 0 means clean, 1 means vulnerability findings.
    if result.returncode not in (0, 1):
        raise DependencyVerificationError(
            f"OSV-Scanner failed with exit code {result.returncode}."
        )

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise DependencyVerificationError(
            "OSV-Scanner returned invalid JSON."
        ) from exc

    if not isinstance(report, dict):
        raise DependencyVerificationError(
            "OSV-Scanner returned an unexpected report format."
        )

    packages_scanned, findings_count, findings = _extract_findings(
        report, lockfile
    )

    if (result.returncode == 1) != (findings_count > 0):
        raise DependencyVerificationError(
            "OSV-Scanner findings and exit code disagree."
        )

    status = "fail" if findings_count else "pass"
    evidence_id = f"dependency-{uuid.uuid4().hex[:12]}"
    run_id = pipeline_run_id or f"run-{uuid.uuid4().hex[:12]}"

    summary = (
        f"Scanned {packages_scanned} package(s); "
        f"{findings_count} known vulnerability group(s)."
    )

    return {
        "evidence_id": evidence_id,
        "pipeline_run_id": run_id,
        "stage": "dependency",
        "status": status,
        "tool_name": "osv-scanner",
        "findings_count": findings_count,
        "summary": summary,
        "policy_decision": "not_evaluated",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "details": {
            "lockfile": lockfile.name,
            "scanner": {
                "name": "osv-scanner",
                "version": scanner_version,
            },
            "packages_scanned": packages_scanned,
            "findings": findings,
        },
    }

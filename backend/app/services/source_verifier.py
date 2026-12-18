import json
import shutil
import subprocess
import tempfile
import uuid

from datetime import datetime, timezone
from pathlib import Path


class SourceVerificationError(RuntimeError):
    """Raised when source verification cannot be completed safely."""


def _run_git(repo: Path, *args: str) -> str:
    """Run Git without a shell and return successful command output."""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SourceVerificationError(
            "A Git command could not be completed."
        ) from exc

    if result.returncode != 0:
        raise SourceVerificationError(
            "Git could not read the configured repository or commit."
        )

    return result.stdout.strip()


def _run_gitleaks(repo: Path) -> dict:
    """Scan Git history and return only safe, summarized findings."""
    executable = shutil.which("gitleaks")
    if not executable:
        raise SourceVerificationError(
            "Gitleaks is not installed or is not available on PATH."
        )

    try:
        version_result = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SourceVerificationError(
            "The Gitleaks version could not be checked."
        ) from exc

    if version_result.returncode != 0:
        raise SourceVerificationError(
            "Gitleaks could not run its version check."
        )

    tool_version = version_result.stdout.strip() or "unknown"

    with tempfile.TemporaryDirectory(
        prefix="securesphere-gitleaks-"
    ) as temp_dir:
        report_path = Path(temp_dir) / "report.json"
        # Never let the target repository choose scan rules or exclusions.
        config_path = Path(temp_dir) / "gitleaks.toml"
        config_path.write_text('[extend]\nuseDefault = true\n', encoding="utf-8")
        ignore_path = Path(temp_dir) / ".gitleaksignore"
        ignore_path.write_text("", encoding="utf-8")

        command = [
            executable,
            "git",
            "--config", str(config_path),
            "--gitleaks-ignore-path", str(ignore_path),
            "--ignore-gitleaks-allow",
            "--redact",
            "--exit-code", "2",
            "--report-format", "json",
            "--report-path", str(report_path),
            "--no-banner",
            "--no-color",
            str(repo),
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SourceVerificationError(
                "The Gitleaks scan timed out."
            ) from exc
        except OSError as exc:
            raise SourceVerificationError(
                "Gitleaks could not be started."
            ) from exc

        # Exit code 0 means no findings; code 2 is our configured
        # findings code. Other codes indicate a scan/tooling failure.
        if result.returncode not in (0, 2):
            raise SourceVerificationError(
                "Gitleaks failed to complete the history scan."
            )

        if report_path.exists():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SourceVerificationError(
                    "Gitleaks produced an unreadable report."
                ) from exc
        else:
            raise SourceVerificationError("Gitleaks did not produce a report.")

        if report is None:
            report = []

        if not isinstance(report, list):
            raise SourceVerificationError(
                "Gitleaks returned an unexpected report format."
            )

        finding_count = len(report)

        if result.returncode == 2 and finding_count == 0:
            raise SourceVerificationError(
                "Gitleaks reported a finding but its report was empty."
            )

        if result.returncode == 0 and finding_count != 0:
            raise SourceVerificationError(
                "Gitleaks report and exit code disagree."
            )

        return {
            "tool": "gitleaks",
            "version": tool_version,
            "status": "findings" if finding_count else "clean",
            "findings_count": finding_count,
        }


def verify_source_repository(
    repo_path: Path,
    require_signed_commits: bool = False,
    pipeline_run_id: str | None = None,
) -> dict:
    """
    Capture source metadata, signature status, worktree status,
    and a redacted Gitleaks summary.

    This function does not approve a release. The central policy
    engine will be implemented in a later phase.
    """
    repo = Path(repo_path).expanduser().resolve()

    if not repo.is_dir():
        raise SourceVerificationError(
            "The configured source repository directory does not exist."
        )

    top_level = Path(
        _run_git(repo, "rev-parse", "--show-toplevel")
    ).resolve()

    commit_hash = _run_git(repo, "rev-parse", "HEAD")
    author_name = _run_git(repo, "show", "-s", "--format=%an", "HEAD")
    subject = _run_git(repo, "show", "-s", "--format=%s", "HEAD")
    committed_at = _run_git(repo, "show", "-s", "--format=%cI", "HEAD")

    # Git's %G? format records signature verification status:
    # G=good/trusted, U=good but trust unknown, N=unsigned,
    # and other values indicate invalid, expired, revoked, or
    # unavailable verification.
    signature_code = _run_git(repo, "log", "-1", "--format=%G?", "HEAD")
    # Git can report N for a signed commit when its verifier is unavailable.
    raw_commit = _run_git(repo, "cat-file", "commit", "HEAD")
    headers = raw_commit.split("\n\n", 1)[0]
    if signature_code == "N" and any(
        line.startswith(("gpgsig ", "gpgsig-sha256 "))
        for line in headers.splitlines()
    ):
        signature_code = "E"

    signature_names = {
        "G": "valid_trusted",
        "U": "valid_untrusted",
        "N": "unsigned",
        "B": "bad",
        "X": "expired",
        "Y": "valid_expired_key",
        "R": "revoked",
        "E": "verification_error",
    }
    signature_status = signature_names.get(
        signature_code, "unknown"
    )

    # An empty porcelain response means the worktree is clean.
    worktree_dirty = bool(
        _run_git(repo, "status", "--porcelain")
    )

    secret_scan = _run_gitleaks(top_level)
    failures = []
    warnings = []

    if secret_scan["findings_count"] > 0:
        failures.append(
            f"{secret_scan['findings_count']} secret finding(s) detected"
        )

    invalid_signatures = {"B", "X", "Y", "R", "E"}

    if signature_code in invalid_signatures:
        failures.append(
            f"Commit signature status is {signature_status}"
        )
    elif require_signed_commits and signature_code != "G":
        failures.append(
            "A valid, trusted commit signature is required"
        )
    elif signature_code != "G":
        warnings.append(
            f"Commit signature is not confirmed as trusted: "
            f"{signature_status}"
        )

    if worktree_dirty:
        warnings.append(
            "The working tree has uncommitted or untracked changes; "
            "the secret scan covers committed history only"
        )

    if failures:
        overall_status = "fail"
    elif warnings:
        overall_status = "warn"
    else:
        overall_status = "pass"

    evidence_id = f"source-{uuid.uuid4().hex[:12]}"
    run_id = pipeline_run_id or f"run-{uuid.uuid4().hex[:12]}"

    summary = (
        f"Commit {commit_hash[:12]}; "
        f"{secret_scan['findings_count']} secret finding(s); "
        f"signature {signature_status}; "
        f"working tree {'dirty' if worktree_dirty else 'clean'}."
    )

    return {
        "evidence_id": evidence_id,
        "pipeline_run_id": run_id,
        "stage": "source",
        "status": overall_status,
        "tool_name": "git+gitleaks",
        "findings_count": secret_scan["findings_count"],
        "summary": summary,
        "policy_decision": "not_evaluated",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "details": {
            # Return the repository basename rather than its full
            # local filesystem path.
            "repository": top_level.name,
            "commit_hash": commit_hash,
            "commit_subject": subject,
            "author_name": author_name,
            "committed_at": committed_at,
            "signature_status": signature_status,
            "signature_required": require_signed_commits,
            "working_tree_status": (
                "dirty" if worktree_dirty else "clean"
            ),
            "secret_scan": secret_scan,
            "secret_scan_scope": "committed_history_only",
            "failures": failures,
            "warnings": warnings,
        },
    }

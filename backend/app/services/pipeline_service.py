import hashlib
import json
import uuid

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.repositories.pipeline_run_repository import create_pipeline_run
from app.repositories.evidence_repository import create_evidence_record
from app.repositories.audit_repository import create_audit_event
from app.services.source_verifier import verify_source_repository, _run_git
from app.services.dependency_verifier import verify_dependency_lockfile
from app.services.sbom_verifier import verify_dependency_sbom
from app.services.build_verifier import get_build_config, verify_secure_build, BuildVerificationError
from app.services.signing_verifier import get_signing_config, sign_build_artifacts, SigningVerificationError
from app.services.container_verifier import get_container_config, verify_container_release, ContainerVerificationError
from app.services.policy_service import get_policy_config, evaluate_gate, PolicyConfigurationError
from app.repositories.policy_repository import create_policy_decision, add_evidence_to_policy_decision, finalize_policy_decision


class PipelineExecutionError(RuntimeError):
    """Raised when pipeline orchestration or persistence cannot complete."""


def _validate_pipeline_inputs(source_repo: Path, lockfile: Path) -> dict:
    """Require a clean checkout and a tracked, in-repository dependency input."""
    try:
        repo = source_repo.resolve()
        root = Path(_run_git(repo, "rev-parse", "--show-toplevel")).resolve()
        path = lockfile.resolve()
        relative = path.relative_to(root).as_posix()
        if _run_git(root, "status", "--porcelain", "--untracked-files=all"):
            raise ValueError("dirty checkout")
        _run_git(root, "ls-files", "--error-unmatch", "--", relative)
        # Includes must also be tracked and bound to this run.
        from app.services.sbom_verifier import _parse_pinned_requirements
        files = set()
        _parse_pinned_requirements(lockfile, _files=files)
        digests = {}
        for input_path in files:
            name = input_path.relative_to(root).as_posix()
            mode = _run_git(root, "ls-files", "--stage", "--error-unmatch", "--", name)
            if not mode.startswith("100"):
                raise ValueError("input must be a regular tracked file")
            digests[name] = hashlib.sha256(input_path.read_bytes()).hexdigest()
        return {
            "commit_hash": _run_git(root, "rev-parse", "HEAD"),
            "lockfile_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "requirements_sha256": digests,
        }
    except Exception as exc:
        raise PipelineExecutionError(
            "Pipeline inputs must use a clean Git checkout and its tracked lockfile."
        ) from exc


def _canonical_evidence_digest(evidence: dict) -> str:
    """Calculate SHA-256 over deterministic evidence JSON."""
    canonical_json = json.dumps(
        evidence,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    return hashlib.sha256(canonical_json).hexdigest()


def run_verification_pipeline(
    session: Session,
    *,
    source_repo: Path,
    dependency_lockfile: Path,
    require_signed_commits: bool = False,
    scanner_path: str | None = None,
    syft_path: str | None = None,
    actor: str = "securesphere-api",
) -> dict:
    """
    Run verification, optional secure build and signing under one pipeline ID.

    Scanners execute independently before database persistence.
    Successful evidence, stage failures, and the terminal pipeline
    status are persisted together in one database transaction.
    """
    pipeline_run_id = f"run-{uuid.uuid4().hex[:12]}"
    started_at = datetime.now(timezone.utc)
    input_identity = _validate_pipeline_inputs(source_repo, dependency_lockfile)
    try:
        build_config = get_build_config()
        signing_config = get_signing_config()
        container_config = get_container_config()
        policy_config = get_policy_config()
        if signing_config and not build_config:
            raise SigningVerificationError("Signing requires the secure build stage.")
        if container_config and not (build_config and signing_config and policy_config):
            raise ContainerVerificationError("Container verification requires build, signing and policy gates.")
    except (BuildVerificationError, SigningVerificationError, ContainerVerificationError, PolicyConfigurationError) as exc:
        raise PipelineExecutionError("Verification stage configuration is invalid.") from exc
    stage_names = (["source", "dependency", "sbom"] + (["build"] if build_config else [])
                   + (["signing"] if signing_config else []) + (["container"] if container_config else []))

    stages = [
        (
            "source",
            verify_source_repository,
            (source_repo,),
            {
                "require_signed_commits": require_signed_commits,
                "pipeline_run_id": pipeline_run_id,
            },
        ),
        (
            "dependency",
            verify_dependency_lockfile,
            (dependency_lockfile,),
            {
                "scanner_path": scanner_path,
                "pipeline_run_id": pipeline_run_id,
            },
        ),
        (
            "sbom",
            verify_dependency_sbom,
            (dependency_lockfile,),
            {
                "syft_path": syft_path,
                "pipeline_run_id": pipeline_run_id,
            },
        ),
    ]

    evidence_items = []
    stage_errors = []
    policy_evaluations = []

    def gate(stage):
        if not policy_config:
            return True
        decision = evaluate_gate(evidence_items, stage_errors, required_stages=stage_names[:stage_names.index(stage) + 1],
                                 pipeline_run_id=pipeline_run_id, config=policy_config)
        policy_evaluations.append(decision)
        return decision["decision"] == "allow"

    def denied():
        return any(item["decision"] == "deny" for item in policy_evaluations)

    for stage_name, verifier, args, kwargs in stages:
        try:
            evidence = verifier(*args, **kwargs)
        except Exception as exc:
            stage_errors.append(
                {
                    "stage": stage_name,
                    "error_type": type(exc).__name__,
                    "message": "Verification stage could not complete.",
                }
            )
            if not gate(stage_name):
                break
            continue

        if not isinstance(evidence, dict):
            raise PipelineExecutionError(
                f"The {stage_name} verifier returned an invalid evidence object."
            )

        if evidence.get("pipeline_run_id") != pipeline_run_id:
            raise PipelineExecutionError(
                f"The {stage_name} verifier returned an unexpected pipeline run ID."
            )

        if evidence.get("stage") != stage_name:
            raise PipelineExecutionError(
                f"The {stage_name} verifier returned an unexpected evidence stage."
            )

        if evidence.get("status") not in {"pass", "warn", "fail"}:
            raise PipelineExecutionError(f"The {stage_name} verifier returned an invalid status.")

        evidence.setdefault("details", {})["input_identity"] = input_identity
        if stage_name == "source" and evidence["details"].get("commit_hash") != input_identity["commit_hash"]:
            raise PipelineExecutionError("Source evidence does not match the checked commit.")
        evidence_items.append(evidence)
        if not gate(stage_name):
            break

    if _validate_pipeline_inputs(source_repo, dependency_lockfile) != input_identity:
        raise PipelineExecutionError("Pipeline inputs changed during verification.")
    for item in evidence_items:
        if item["stage"] == "source" and item.get("details", {}).get("commit_hash") != input_identity["commit_hash"]:
            raise PipelineExecutionError("Source evidence does not match the checked commit.")
        item.setdefault("details", {})["input_identity"] = input_identity

    if build_config:
        if denied() or stage_errors or any(item["status"] == "fail" for item in evidence_items):
            evidence_items.append({
                "evidence_id": f"build-{uuid.uuid4().hex[:12]}", "pipeline_run_id": pipeline_run_id,
                "stage": "build", "status": "fail", "tool_name": "docker-isolated-build",
                "findings_count": 1, "summary": "Build was not executed because a prerequisite stage failed.",
                "policy_decision": "not_evaluated", "checked_at": datetime.now(timezone.utc).isoformat(),
                "details": {"execution_status": "blocked", "input_identity": input_identity},
            })
        else:
            try:
                sbom_evidence = next(item for item in evidence_items if item["stage"] == "sbom")
                build_evidence = verify_secure_build(
                    source_repo, commit_hash=input_identity["commit_hash"], pipeline_run_id=pipeline_run_id,
                    config=build_config, input_identity=input_identity,
                    sbom_sha256=sbom_evidence["details"]["sbom_sha256"],
                )
                if _validate_pipeline_inputs(source_repo, dependency_lockfile) != input_identity:
                    raise BuildVerificationError("Source changed while the build was running.")
                evidence_items.append(build_evidence)
            except Exception as exc:
                stage_errors.append({"stage": "build", "error_type": type(exc).__name__,
                                     "message": "Secure build could not complete; artifacts are not approved."})
        gate("build")

    if signing_config:
        build_evidence = next((item for item in evidence_items if item["stage"] == "build"), None)
        if denied() or stage_errors or not build_evidence or any(item["status"] == "fail" for item in evidence_items):
            evidence_items.append({
                "evidence_id": f"signing-{uuid.uuid4().hex[:12]}", "pipeline_run_id": pipeline_run_id,
                "stage": "signing", "status": "fail", "tool_name": "cosign",
                "findings_count": 1, "summary": "Signing was blocked because a prerequisite stage failed.",
                "policy_decision": "not_evaluated", "checked_at": datetime.now(timezone.utc).isoformat(),
                "details": {"execution_status": "blocked", "signature_status": "not_verified"},
            })
        else:
            try:
                signing_evidence = sign_build_artifacts(
                    build_evidence, config=signing_config,
                    artifact_root=build_config.artifact_root, source_repo=source_repo,
                )
                if _validate_pipeline_inputs(source_repo, dependency_lockfile) != input_identity:
                    raise SigningVerificationError("Source changed during signing.")
                evidence_items.append(signing_evidence)
            except Exception as exc:
                stage_errors.append({"stage": "signing", "error_type": type(exc).__name__,
                                     "message": "Artifact signing could not complete; release is not approved."})
        gate("signing")

    if container_config:
        if denied() or stage_errors or any(item["status"] == "fail" for item in evidence_items):
            evidence_items.append({
                "evidence_id": f"container-{uuid.uuid4().hex[:12]}", "pipeline_run_id": pipeline_run_id,
                "stage": "container", "status": "fail", "tool_name": "trivy", "findings_count": 1,
                "summary": "Container verification was blocked by a prerequisite or policy decision.",
                "details": {"execution_status": "blocked", "artifact_binding_verified": False},
            })
        else:
            try:
                container = verify_container_release(build_config.artifact_root / pipeline_run_id,
                    trust=signing_config.trust, expected_run_id=pipeline_run_id,
                    expected_commit=input_identity["commit_hash"], config=container_config,
                    signing_evidence=next(item for item in evidence_items if item["stage"] == "signing"))
                if _validate_pipeline_inputs(source_repo, dependency_lockfile) != input_identity:
                    raise ContainerVerificationError("Source changed during container verification.")
                evidence_items.append(container)
            except Exception as exc:
                stage_errors.append({"stage": "container", "error_type": type(exc).__name__,
                                     "message": "Final image verification could not complete safely."})
        gate("container")

    policy_decision = "deny" if denied() else ("allow" if policy_config else "not_evaluated")

    source_evidence = next(
        (item for item in evidence_items if item["stage"] == "source"),
        None,
    )
    source_details = source_evidence.get("details", {}) if source_evidence else {}

    try:
        with session.begin():
            pipeline_run = create_pipeline_run(
                session,
                external_run_id=pipeline_run_id,
                repository=source_details.get("repository"),
                commit_sha=source_details.get("commit_hash"),
                metadata={
                    "stages": stage_names,
                    "policy_decision": policy_decision,
                    "stage_errors": [
                        {
                            "stage": error["stage"],
                            "error_type": error["error_type"],
                        }
                        for error in stage_errors
                    ],
                },
            )

            pipeline_run.status = "running"
            pipeline_run.started_at = started_at

            create_audit_event(
                session,
                event_type="pipeline.started",
                actor=actor,
                details={
                    "stages": stage_names,
                    "started_at": started_at.isoformat(),
                },
                pipeline_run_id=pipeline_run.id,
            )

            stored_evidence = {}
            for item in evidence_items:
                evidence_record = create_evidence_record(
                    session,
                    evidence_id=item["evidence_id"],
                    pipeline_run_id=pipeline_run.id,
                    stage=item["stage"],
                    status=item["status"],
                    findings_count=item["findings_count"],
                    content_sha256=_canonical_evidence_digest(item),
                    tool_name=item["tool_name"],
                    summary=item["summary"],
                    payload=item,
                )
                stored_evidence[item["evidence_id"]] = evidence_record.id

                create_audit_event(
                    session,
                    event_type="evidence.persisted",
                    actor=actor,
                    details={
                        "stage": item["stage"],
                        "status": item["status"],
                        "findings_count": item["findings_count"],
                    },
                    pipeline_run_id=pipeline_run.id,
                    evidence_record_id=evidence_record.id,
                )

            for evaluation in policy_evaluations:
                record = create_policy_decision(session, pipeline_run_id=pipeline_run.id,
                    policy_id=evaluation["policy_id"], policy_version=evaluation["policy_version"],
                    decision=evaluation["decision"], rationale="; ".join(evaluation["reasons"]) or "Required stage evidence verified.",
                    details=evaluation)
                for evidence_id in evaluation["evidence_ids"]:
                    add_evidence_to_policy_decision(session, policy_decision_id=record.id, evidence_record_id=stored_evidence[evidence_id])
                finalize_policy_decision(session, record.id)
                create_audit_event(session, event_type="policy.evaluated", actor=actor,
                    pipeline_run_id=pipeline_run.id, policy_decision_id=record.id,
                    details={"stage": evaluation["stage"], "decision": evaluation["decision"], "reasons": evaluation["reasons"]})

            for error in stage_errors:
                create_audit_event(
                    session,
                    event_type="verification.stage_failed",
                    actor=actor,
                    details={
                        "stage": error["stage"],
                        "error_type": error["error_type"],
                        "message": error["message"],
                    },
                    pipeline_run_id=pipeline_run.id,
                )

            failed_stages = sorted(
                {error["stage"] for error in stage_errors}
                | {item["stage"] for item in evidence_items if item["status"] == "fail"}
            )
            final_status = "failed" if failed_stages or denied() else "completed"
            pipeline_run.status = final_status
            pipeline_run.completed_at = datetime.now(timezone.utc)

            create_audit_event(
                session,
                event_type=(
                    "pipeline.failed" if final_status == "failed" else "pipeline.completed"
                ),
                actor=actor,
                details={
                    "evidence_count": len(evidence_items),
                    "failed_stages": failed_stages,
                    "policy_decision": policy_decision,
                },
                pipeline_run_id=pipeline_run.id,
            )

    except Exception as exc:
        raise PipelineExecutionError(
            "Pipeline evidence could not be persisted; the database transaction was rolled back."
        ) from exc

    return {
        "pipeline_run_id": pipeline_run_id,
        "status": final_status,
        "policy_decision": policy_decision,
        "evidence": evidence_items,
        "evidence_count": len(evidence_items),
        "stage_errors": stage_errors,
        "policy_evaluations": policy_evaluations,
        "policy_scope": "verification" if policy_config else None,
    }

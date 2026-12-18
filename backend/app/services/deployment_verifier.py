"""Authorize an exact single-platform image against finalized database evidence.

Admission never pulls images, runs kubectl or accepts client-provided evidence.
The database and the operator's policy/configuration are the trust authorities.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
import re
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import PipelineRun, EvidenceRecord, PolicyDecision, policy_decision_evidence
from app.repositories.audit_repository import create_audit_event
from app.repositories.evidence_repository import create_evidence_record
from app.repositories.policy_repository import (create_policy_decision,
    add_evidence_to_policy_decision, finalize_policy_decision)
from app.services.policy_service import PolicyConfig, get_policy_config, evaluate_gate
from app.services.signing_verifier import _canonical


STAGES = ("source", "dependency", "sbom", "build", "signing", "container")
RUN_ANNOTATION = "securesphere.io/run-id"
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
RUN_ID = re.compile(r"[A-Za-z0-9._:-]{3,100}")


class DeploymentVerificationError(RuntimeError):
    pass


@dataclass(frozen=True)
class DeploymentConfig:
    namespaces: tuple[str, ...]
    maximum_age_minutes: int = 1440

    def __post_init__(self):
        if (not self.namespaces or len(set(self.namespaces)) != len(self.namespaces)
                or not all(DNS_LABEL.fullmatch(n) for n in self.namespaces)
                or not 1 <= self.maximum_age_minutes <= 10080):
            raise DeploymentVerificationError("Invalid deployment configuration.")


def get_deployment_config() -> DeploymentConfig:
    if os.environ.get("SECURESPHERE_DEPLOYMENT_ENABLED", "false").lower() != "true":
        raise DeploymentVerificationError("Deployment verification is disabled.")
    try:
        return DeploymentConfig(tuple(os.environ.get("SECURESPHERE_DEPLOYMENT_NAMESPACES", "").split(",")),
            int(os.environ.get("SECURESPHERE_DEPLOYMENT_MAX_AGE_MINUTES", "1440")))
    except (ValueError, TypeError) as exc:
        raise DeploymentVerificationError("Invalid deployment configuration.") from exc


def image_digest(image: str) -> str | None:
    """Require an explicit registry/repository and sha256; tags/index aliases deny."""
    if not isinstance(image, str) or len(image) > 512 or image.count("@") != 1:
        return None
    repository, digest = image.split("@")
    registry, separator, path = repository.partition("/")
    if (not separator or not DIGEST.fullmatch(digest)
            or not re.fullmatch(r"(?:localhost|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::[0-9]{1,5})?", registry)
            or not ("." in registry or ":" in registry or registry == "localhost")
            or not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*", path)):
        return None
    return digest


def _sha(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _load_release(session, run_id):
    run = session.execute(select(PipelineRun).where(PipelineRun.external_run_id == run_id)).scalar_one_or_none()
    if run is None:
        return None, [], [], set()
    evidence = list(session.execute(select(EvidenceRecord).where(
        EvidenceRecord.pipeline_run_id == run.id, EvidenceRecord.stage.in_(STAGES))).scalars())
    decisions = list(session.execute(select(PolicyDecision).where(
        PolicyDecision.pipeline_run_id == run.id,
        PolicyDecision.policy_id == "securesphere-stage-gate")).scalars())
    links = set(session.execute(select(policy_decision_evidence.c.policy_decision_id,
        policy_decision_evidence.c.evidence_record_id).join(PolicyDecision,
        PolicyDecision.id == policy_decision_evidence.c.policy_decision_id).where(
        PolicyDecision.pipeline_run_id == run.id)).all())
    return run, evidence, decisions, links


def _assess_release(snapshot, *, run_id, image, namespace, config, policy, now):
    """Validate stored bytes, chain links, current policy and freshness before admission."""
    run, records, decisions, links = snapshot
    reasons = []
    digest = image_digest(image)
    if digest is None:
        reasons.append("immutable_registry_image_required")
    if namespace not in config.namespaces:
        reasons.append("namespace_not_authorized")
    if run is None:
        return reasons + ["release_not_found"], [], None
    if (run.status != "completed" or run.metadata_json.get("policy_decision") != "allow"
            or run.metadata_json.get("stages") != list(STAGES)):
        reasons.append("release_not_completed_and_allowed")
    if len(records) != len(STAGES) or {r.stage for r in records} != set(STAGES):
        return reasons + ["complete_release_evidence_required"], [], None
    records = sorted(records, key=lambda r: STAGES.index(r.stage))
    evidence = [r.payload for r in records]
    for record in records:
        item = record.payload
        if (not isinstance(item, dict) or _sha(item) != record.content_sha256
                or item.get("pipeline_run_id") != run_id or item.get("evidence_id") != record.evidence_id
                or item.get("stage") != record.stage or item.get("status") != record.status
                or item.get("tool_name") != record.tool_name or item.get("findings_count") != record.findings_count):
            return reasons + ["evidence_integrity_failed"], [], None
    current = evaluate_gate(evidence, [], required_stages=list(STAGES), pipeline_run_id=run_id, config=policy)
    if current["decision"] != "allow":
        reasons.append("current_verification_policy_denied")
    if (len(decisions) != len(STAGES)
            or {d.details.get("stage") for d in decisions} != set(STAGES)
            or any(d.finalized_at is None or d.decision != "allow" for d in decisions)):
        return reasons + ["finalized_verification_allows_required"], evidence, None
    final = next(d for d in decisions if d.details["stage"] == "container")
    expected_links = {r.id for r in records}
    actual_links = {e for d, e in links if d == final.id}
    if (actual_links != expected_links or final.details.get("policy_scope") != "verification"
            or final.details.get("decision") != "allow"
            or final.details.get("policy_sha256") != current["policy_sha256"]
            or final.details.get("input_sha256") != current["input_sha256"]
            or final.details.get("evidence_ids") != [r.evidence_id for r in records]):
        reasons.append("verification_decision_binding_failed")
    source, dependency, sbom, build, signing, container = evidence
    bd, sd, cd = (e.get("details", {}) for e in (build, signing, container))
    if (not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in (bd.get("sbom_sha256"), cd.get("artifact_sha256")))
            or source.get("details", {}).get("commit_hash") != run.commit_sha
            or not run.commit_sha or bd.get("commit_hash") != run.commit_sha
            or sd.get("commit_hash") != run.commit_sha or cd.get("commit_hash") != run.commit_sha
            or sd.get("build_evidence_sha256") != records[3].content_sha256
            or cd.get("build_evidence_sha256") != records[3].content_sha256
            or cd.get("signature_evidence_sha256") != records[4].content_sha256
            or bd.get("sbom_sha256") != sbom.get("details", {}).get("sbom_sha256")
            or sd.get("sbom_sha256") != bd.get("sbom_sha256")
            or not any(a.get("sha256") == cd.get("artifact_sha256") for a in bd.get("artifacts", []))):
        reasons.append("release_chain_binding_failed")
    if digest is None or cd.get("image_manifest_digest") != digest:
        reasons.append("image_digest_not_approved")
    try:
        checked = datetime.fromisoformat(container["checked_at"].replace("Z", "+00:00"))
        age = (now - checked).total_seconds()
        if not -300 <= age <= config.maximum_age_minutes * 60:
            reasons.append("image_approval_expired")
    except (KeyError, ValueError, TypeError):
        reasons.append("invalid_approval_timestamp")
    return reasons, evidence, final


def verify_deployment(session: Session, *, run_id: str, image: str, namespace: str,
                      config: DeploymentConfig, policy: PolicyConfig,
                      actor="securesphere-deployment", dry_run=False, request_details=None) -> dict:
    """Check and record admission atomically. Dry runs make no database writes."""
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        raise DeploymentVerificationError("Invalid release identity.")
    now = datetime.now(timezone.utc)
    try:
        with session.begin():
            from app.services.runtime_verifier import lock_image, image_is_revoked
            digest = image_digest(image)
            if digest:
                lock_image(session, digest)
            snapshot = _load_release(session, run_id)
            reasons, upstream, approval = _assess_release(snapshot, run_id=run_id, image=image,
                namespace=namespace, config=config, policy=policy, now=now)
            if digest and image_is_revoked(session, digest):
                reasons.append("runtime_image_untrusted")
            evidence = {"evidence_id": "deployment-" + uuid.uuid4().hex[:12], "pipeline_run_id": run_id,
                "stage": "deployment", "status": "fail" if reasons else "pass", "tool_name": "securesphere-admission",
                "findings_count": len(reasons), "summary": "Deployment digest denied." if reasons else "Deployment digest approved.",
                "checked_at": now.isoformat(), "details": {"image": image, "image_digest": image_digest(image),
                    "namespace": namespace, "deployment_authorized": not reasons, "reasons": reasons,
                    "verification_decision_id": str(approval.id) if approval else None,
                    "request": request_details or {}, "dry_run": dry_run}}
            evaluation = evaluate_gate(upstream + [evidence], [], required_stages=list(STAGES) + ["deployment"],
                                       pipeline_run_id=run_id, config=policy)
            evaluation.update(policy_id="securesphere-deployment-gate", policy_scope="deployment-admission")
            if reasons and evaluation["decision"] == "allow":
                # An invalid operator policy cannot override the integrity checks.
                evaluation.update(decision="deny", reasons=["deployment_authority_missing"])
            evaluation["reasons"] = sorted(set(evaluation["reasons"] + reasons))
            result = {"pipeline_run_id": run_id, "evidence": evidence, "policy_decision": evaluation["decision"],
                "policy_evaluation": evaluation, "dry_run": dry_run, "persisted": False,
                "scope": "exact-image-admission", "deployment_executed": False}
            if not dry_run:
                run = snapshot[0]
                record = decision = None
                if run:
                    record = create_evidence_record(session, evidence_id=evidence["evidence_id"], pipeline_run_id=run.id,
                        stage="deployment", status=evidence["status"], findings_count=evidence["findings_count"],
                        content_sha256=_sha(evidence), tool_name=evidence["tool_name"], summary=evidence["summary"], payload=evidence)
                    decision = create_policy_decision(session, pipeline_run_id=run.id,
                        policy_id=evaluation["policy_id"], policy_version=evaluation["policy_version"], decision=evaluation["decision"],
                        rationale="; ".join(evaluation["reasons"]) or "Exact image bound to a finalized verification allow.", details=evaluation)
                    used = {item["evidence_id"] for item in upstream}
                    for item in [r for r in snapshot[1] if r.evidence_id in used] + [record]:
                        add_evidence_to_policy_decision(session, policy_decision_id=decision.id, evidence_record_id=item.id)
                    finalize_policy_decision(session, decision.id)
                create_audit_event(session, event_type="deployment." + evaluation["decision"], actor=actor,
                    pipeline_run_id=run.id if run else None, evidence_record_id=record.id if record else None,
                    policy_decision_id=decision.id if decision else None,
                    details={"requested_run_id": run_id, "image": image, "namespace": namespace,
                             "reasons": evaluation["reasons"], "request": request_details or {}})
                result["persisted"] = True
                result["policy_decision_id"] = str(decision.id) if decision else None
            return result
    except Exception as exc:
        raise DeploymentVerificationError("Deployment authorization could not complete or persist safely.") from exc


def configured_policy():
    policy = get_policy_config()
    if policy is None:
        raise DeploymentVerificationError("Deployment requires policy gates.")
    return policy


def pod_release(request: dict, config: DeploymentConfig) -> tuple[str, str, str]:
    """Validate every regular/init container; unsupported ephemeral containers deny."""
    resource = request.get("resource", {})
    if (request.get("operation") not in {"CREATE", "UPDATE"}
            or resource.get("group", "") != "" or resource.get("version") != "v1" or resource.get("resource") != "pods"
            or request.get("subResource", "") not in {"", "ephemeralcontainers"}):
        raise DeploymentVerificationError("Unsupported admission request.")
    obj = request.get("object", {})
    metadata, spec = obj.get("metadata", {}), obj.get("spec", {})
    namespace = request.get("namespace", "")
    if (obj.get("apiVersion") != "v1" or obj.get("kind") != "Pod"
            or namespace not in config.namespaces or metadata.get("namespace", namespace) != namespace
            or spec.get("ephemeralContainers")):
        raise DeploymentVerificationError("Pod namespace or container type is not authorized.")
    run_id = metadata.get("annotations", {}).get(RUN_ANNOTATION, "")
    containers = spec.get("containers", [])
    init = spec.get("initContainers", [])
    if (not isinstance(containers, list) or not containers or not isinstance(init, list)
            or len(containers) + len(init) > 32):
        raise DeploymentVerificationError("Invalid container inventory.")
    images = [c.get("image") for c in containers + init]
    names = [c.get("name") for c in containers + init]
    if (not all(isinstance(n, str) and DNS_LABEL.fullmatch(n) for n in names)
            or len(set(names)) != len(names) or not all(isinstance(i, str) and image_digest(i) for i in images)
            or len(set(images)) != 1 or not RUN_ID.fullmatch(run_id)):
        raise DeploymentVerificationError("All Pod containers must use the exact approved release image and run annotation.")
    return run_id, images[0], namespace

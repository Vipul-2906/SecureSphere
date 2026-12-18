"""Controlled, internally consistent DB authority fixtures, not real scanner evidence."""
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from app.services.deployment_verifier import STAGES, _sha
from app.services.policy_service import evaluate_gate
from app.repositories.pipeline_run_repository import create_pipeline_run
from app.repositories.evidence_repository import create_evidence_record
from app.repositories.policy_repository import (create_policy_decision, add_evidence_to_policy_decision, finalize_policy_decision)

RUN = "run-deployment-fixture"
COMMIT = "a" * 40
IMAGE = "registry.example.test/team/app@sha256:" + "b" * 64
NAMESPACE = "securesphere-workloads"


def make_snapshot(policy, *, run_id=RUN, digest="sha256:" + "b" * 64):
    run = SimpleNamespace(id=uuid4(), external_run_id=run_id, commit_sha=COMMIT, status="completed",
        metadata_json={"stages": list(STAGES), "policy_decision": "allow"})
    records, decisions, links = [], [], set()
    for stage in STAGES:
        details = {"commit_hash": COMMIT}
        if stage == "sbom":
            details["sbom_sha256"] = "c" * 64
        if stage == "build":
            details.update(sbom_sha256="c" * 64, artifacts=[{"sha256": "d" * 64}])
        if stage == "signing":
            details.update(build_evidence_sha256=records[3].content_sha256, sbom_sha256="c" * 64,
                signature_status="verified", attestation_status="verified")
        if stage == "container":
            details.update(build_evidence_sha256=records[3].content_sha256,
                signature_evidence_sha256=records[4].content_sha256, artifact_binding_verified=True,
                artifact_sha256="d" * 64, image_manifest_digest=digest,
                severity_counts=dict.fromkeys(["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"], 0))
        payload = {"evidence_id": f"{stage}-{uuid4().hex[:12]}", "pipeline_run_id": run_id, "stage": stage,
            "status": "pass", "tool_name": "controlled-fixture", "findings_count": 0, "summary": "Controlled fixture",
            "checked_at": datetime.now(timezone.utc).isoformat(), "details": details}
        record = SimpleNamespace(id=uuid4(), evidence_id=payload["evidence_id"], stage=stage, status="pass",
            tool_name=payload["tool_name"], findings_count=0, payload=payload, content_sha256=_sha(payload))
        records.append(record)
        evaluation = evaluate_gate([r.payload for r in records], [], required_stages=list(STAGES[:len(records)]),
                                  pipeline_run_id=run_id, config=policy)
        assert evaluation["decision"] == "allow", evaluation
        decision = SimpleNamespace(id=uuid4(), details=evaluation, finalized_at=datetime.now(timezone.utc), decision="allow")
        decisions.append(decision)
        links.update((decision.id, r.id) for r in records)
    return run, records, decisions, links


def persist_snapshot(session, snapshot):
    """Seed a controlled verification authority under normal database guards."""
    run, records, decisions, links = snapshot
    saved_run = create_pipeline_run(session, external_run_id=run.external_run_id,
        commit_sha=run.commit_sha, metadata=run.metadata_json)
    saved_run.status = "running"
    saved_run.started_at = datetime.now(timezone.utc)
    session.flush()
    ids = {}
    for r in records:
        saved = create_evidence_record(session, evidence_id=r.evidence_id, pipeline_run_id=saved_run.id,
            stage=r.stage, status=r.status, findings_count=r.findings_count, content_sha256=r.content_sha256,
            tool_name=r.tool_name, summary=r.payload["summary"], payload=r.payload)
        ids[r.id] = saved.id
    for d in decisions:
        saved = create_policy_decision(session, pipeline_run_id=saved_run.id, policy_id="securesphere-stage-gate",
            policy_version=d.details["policy_version"], decision=d.decision, rationale="Controlled test fixture", details=d.details)
        for decision_id, evidence_id in links:
            if decision_id == d.id:
                add_evidence_to_policy_decision(session, policy_decision_id=saved.id, evidence_record_id=ids[evidence_id])
        finalize_policy_decision(session, saved.id)
    saved_run.status = run.status
    saved_run.completed_at = datetime.now(timezone.utc)
    session.flush()
    return saved_run

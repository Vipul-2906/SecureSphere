"""Correlate trusted Falco alerts with live workloads and withdraw image trust.

Alerts arrive over mTLS. Kubernetes and PostgreSQL independently supply workload
and release identity; an alert cannot choose an image/run to revoke on its own.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db.models import EvidenceRecord, PipelineRun, PolicyDecision, policy_decision_evidence
from app.repositories.audit_repository import create_audit_event
from app.repositories.evidence_repository import create_evidence_record
from app.repositories.policy_repository import (create_policy_decision,
    add_evidence_to_policy_decision, finalize_policy_decision)
from app.services.deployment_verifier import DNS_LABEL, RUN_ANNOTATION, RUN_ID, image_digest, _sha
from app.services.policy_service import PolicyConfig, evaluate_gate


FALCO_VERSION = "0.45.2"
RULES = {"SecureSphere Shell Execution": "Warning", "SecureSphere Executable Write": "Critical",
         "SecureSphere Privileged Container": "Critical",
         "SecureSphere Sensitive File Write Attempt": "Critical",
         "SecureSphere Service Account Token Read Attempt": "Warning",
         "SecureSphere Unexpected TCP Connection": "Warning",
         "SecureSphere Root UID Switch Attempt": "Critical"}
CID = re.compile(r"[0-9a-f]{12,64}")
POD_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


class RuntimeVerificationError(RuntimeError):
    pass


class RuntimeAlertRejected(ValueError):
    pass


def _rules():
    return (Path(__file__).resolve().parents[1] / "policies/runtime_rules.yaml").read_bytes()


@dataclass(frozen=True)
class RuntimeConfig:
    cluster_id: str
    namespaces: tuple[str, ...]
    kubernetes_url: str = "https://kubernetes.default.svc"
    token_file: Path = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    ca_file: Path = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    maximum_event_age_seconds: int = 3600
    rules_source: bytes = field(default_factory=_rules)

    def __post_init__(self):
        url = urlsplit(self.kubernetes_url)
        if (not RUN_ID.fullmatch(self.cluster_id) or not self.namespaces
                or len(set(self.namespaces)) != len(self.namespaces)
                or not all(DNS_LABEL.fullmatch(n) for n in self.namespaces)
                or url.scheme != "https" or not url.hostname or url.username or url.password
                or url.path not in {"", "/"} or url.query or url.fragment
                or not (self.token_file.is_absolute() or self.token_file.as_posix().startswith("/"))
                or not (self.ca_file.is_absolute() or self.ca_file.as_posix().startswith("/"))
                or not 30 <= self.maximum_event_age_seconds <= 86400 or not self.rules_source):
            raise RuntimeVerificationError("Invalid runtime monitoring configuration.")


def get_runtime_config():
    if os.environ.get("SECURESPHERE_RUNTIME_ENABLED", "false").lower() != "true":
        raise RuntimeVerificationError("Runtime monitoring is disabled.")
    try:
        return RuntimeConfig(os.environ.get("SECURESPHERE_CLUSTER_ID", ""),
            tuple(os.environ.get("SECURESPHERE_RUNTIME_NAMESPACES", "").split(",")),
            os.environ.get("SECURESPHERE_KUBERNETES_URL", "https://kubernetes.default.svc"),
            Path(os.environ.get("SECURESPHERE_KUBERNETES_TOKEN_FILE", str(RuntimeConfig.token_file))),
            Path(os.environ.get("SECURESPHERE_KUBERNETES_CA_FILE", str(RuntimeConfig.ca_file))),
            int(os.environ.get("SECURESPHERE_RUNTIME_MAX_EVENT_AGE_SECONDS", "3600")),
            Path(os.environ["SECURESPHERE_RUNTIME_RULES"]).read_bytes() if os.environ.get("SECURESPHERE_RUNTIME_RULES") else _rules())
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeVerificationError("Runtime monitoring configuration is unavailable.") from exc


def lock_image(session, digest):
    """Serialize revocation and admission for an image in PostgreSQL."""
    key = int.from_bytes(hashlib.sha256(digest.encode()).digest()[:8], "big", signed=True)
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})


def image_is_revoked(session, digest):
    return session.execute(select(PolicyDecision.id).where(
        PolicyDecision.policy_id == "securesphere-runtime-trust", PolicyDecision.decision == "deny",
        PolicyDecision.finalized_at.is_not(None), PolicyDecision.details["image_digest"].astext == digest).limit(1)).first() is not None


def parse_alert(alert, config, now):
    if (not isinstance(alert, dict) or alert.get("source") != "syscall" or not isinstance(alert.get("rule"), str)
            or alert.get("rule") not in RULES or alert.get("priority") != RULES[alert["rule"]]
            or not isinstance(alert.get("output_fields"), dict)):
        raise RuntimeAlertRejected("Unrecognized Falco rule, priority or source.")
    try:
        time_value = alert["time"]
        instant = datetime.fromisoformat(time_value.replace("Z", "+00:00"))
        age = (now - instant).total_seconds()
        if not -300 <= age <= config.maximum_event_age_seconds:
            raise ValueError("event expired")
        fields = alert["output_fields"]
        namespace, name, uid = (fields[k] for k in ("k8s.ns.name", "k8s.pod.name", "k8s.pod.uid"))
        cid, digest = fields["container.id"], fields["container.image.digest"]
        node = alert["hostname"]
        if (namespace not in config.namespaces or not POD_NAME.fullmatch(name)
                or not isinstance(uid, str) or not re.fullmatch(r"[a-zA-Z0-9-]{8,100}", uid)
                or not CID.fullmatch(cid) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest)
                or not isinstance(node, str) or not POD_NAME.fullmatch(node)):
            raise ValueError("invalid workload identity")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeAlertRejected("Falco alert lacks fresh, complete workload identity.") from exc
    return {"namespace": namespace, "pod_name": name, "pod_uid": uid, "container_id": cid,
            "image_digest": digest, "node": node, "event_time": time_value,
            "rule": alert["rule"], "priority": alert["priority"]}


def read_pod(namespace, name, config):
    """Bounded TLS Kubernetes GET with rotating token reads and no redirects."""
    url = urlsplit(config.kubernetes_url)
    try:
        token = config.token_file.read_text().strip()
        if not token or len(token) > 16384 or "\n" in token or "\r" in token:
            raise ValueError("invalid service credential")
        connection = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=5,
            context=ssl.create_default_context(cafile=str(config.ca_file)))
        try:
            connection.request("GET", f"/api/v1/namespaces/{namespace}/pods/{name}",
                headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
            response = connection.getresponse()
            data = response.read(512 * 1024 + 1)
            if response.status != 200 or len(data) > 512 * 1024:
                raise ValueError("workload lookup failed")
            return json.loads(data)
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise RuntimeVerificationError("Trusted Kubernetes workload lookup is unavailable.") from exc


def correlate_pod(identity, pod):
    try:
        metadata, spec, status = pod["metadata"], pod["spec"], pod["status"]
        run_id = metadata["annotations"][RUN_ANNOTATION]
        if (pod.get("kind") != "Pod" or pod.get("apiVersion") != "v1"
                or metadata["uid"] != identity["pod_uid"] or metadata["name"] != identity["pod_name"]
                or metadata["namespace"] != identity["namespace"] or spec["nodeName"] != identity["node"]
                or not RUN_ID.fullmatch(run_id)):
            raise ValueError("pod identity mismatch")
        candidates = []
        for entry in status.get("containerStatuses", []) + status.get("initContainerStatuses", []):
            cid = entry.get("containerID", "").partition("://")[2]
            if len(cid) == 64 and cid.startswith(identity["container_id"]):
                candidates.append((entry, cid))
        if len(candidates) != 1:
            raise ValueError("container identity missing/ambiguous")
        entry, cid = candidates[0]
        declared = [c for c in spec.get("containers", []) + spec.get("initContainers", []) if c["name"] == entry["name"]]
        if (len(declared) != 1 or image_digest(declared[0]["image"]) != identity["image_digest"]
                or image_digest(entry.get("imageID", "")) != identity["image_digest"]):
            raise ValueError("observed/declared image mismatch")
        return {**identity, "container_id": cid, "container_name": entry["name"], "run_id": run_id,
                "image": declared[0]["image"], "pod_snapshot_sha256": _sha(pod)}
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeAlertRejected("Alert could not be bound to the observed Pod/container/image.") from exc


def _release_authority(session, workload):
    run = session.execute(select(PipelineRun).where(PipelineRun.external_run_id == workload["run_id"])).scalar_one_or_none()
    if run is None:
        raise RuntimeAlertRejected("Observed workload has no stored release run.")
    records = list(session.execute(select(EvidenceRecord).where(EvidenceRecord.pipeline_run_id == run.id,
        EvidenceRecord.stage.in_(["source", "container", "deployment"]))).scalars())
    source = [r for r in records if r.stage == "source"]
    container = [r for r in records if r.stage == "container" and r.payload.get("details", {}).get("image_manifest_digest") == workload["image_digest"]]
    if len(source) != 1 or len(container) != 1:
        raise RuntimeAlertRejected("Image/source evidence is missing or ambiguous.")
    for record in source + container:
        if _sha(record.payload) != record.content_sha256 or record.payload.get("pipeline_run_id") != run.external_run_id:
            raise RuntimeAlertRejected("Stored release evidence failed integrity verification.")
    if source[0].payload.get("details", {}).get("commit_hash") != run.commit_sha or not run.commit_sha:
        raise RuntimeAlertRejected("Source commit binding is invalid.")
    decisions = list(session.execute(select(PolicyDecision).where(PolicyDecision.pipeline_run_id == run.id,
        PolicyDecision.policy_id == "securesphere-deployment-gate", PolicyDecision.decision == "allow",
        PolicyDecision.finalized_at.is_not(None))).scalars())
    linked = set(session.execute(select(policy_decision_evidence.c.policy_decision_id,
        policy_decision_evidence.c.evidence_record_id).join(PolicyDecision,
        PolicyDecision.id == policy_decision_evidence.c.policy_decision_id).where(PolicyDecision.pipeline_run_id == run.id)).all())
    for decision in decisions:
        for deployment in [r for r in records if r.stage == "deployment" and (decision.id, r.id) in linked]:
            details = deployment.payload.get("details", {})
            request = details.get("request", {})
            if (details.get("image_digest") == workload["image_digest"] and details.get("namespace") == workload["namespace"]
                    and details.get("deployment_authorized") is True and details.get("dry_run") is False
                    and request.get("operation") in {"CREATE", "UPDATE"} and request.get("name") == workload["pod_name"]
                    and _sha(deployment.payload) == deployment.content_sha256
                    and (decision.id, container[0].id) in linked and (decision.id, source[0].id) in linked
                    and decision.details.get("policy_scope") == "deployment-admission"):
                return run, source[0], container[0], deployment, decision
    raise RuntimeAlertRejected("Observed workload has no matching finalized admission allow.")


def ingest_runtime_alert(session: Session, alert: dict, *, config: RuntimeConfig, policy: PolicyConfig,
                         pod_reader=read_pod):
    now = datetime.now(timezone.utc)
    identity = parse_alert(alert, config, now)
    workload = correlate_pod(identity, pod_reader(identity["namespace"], identity["pod_name"], config))
    event_hash = _sha({"cluster_id": config.cluster_id, "alert": alert})
    evidence_id = "runtime-" + event_hash
    try:
        with session.begin():
            lock_image(session, workload["image_digest"])
            existing = session.execute(select(EvidenceRecord).where(EvidenceRecord.evidence_id == evidence_id)).scalar_one_or_none()
            if existing:
                if _sha(existing.payload) != existing.content_sha256:
                    raise RuntimeVerificationError("Stored runtime evidence is invalid.")
                return {"accepted": True, "duplicate": True, "evidence_id": evidence_id,
                        "release_trust": "untrusted", "image_digest": workload["image_digest"]}
            run, source, container, deployment, admission = _release_authority(session, workload)
            evidence = {"evidence_id": evidence_id, "pipeline_run_id": run.external_run_id, "stage": "runtime",
                "status": "fail", "tool_name": "falco", "tool_version": FALCO_VERSION, "findings_count": 1,
                "summary": "Correlated Falco alert withdrew trust in the image.", "checked_at": now.isoformat(),
                "details": {**workload, "cluster_id": config.cluster_id, "commit_hash": run.commit_sha,
                    "alert_sha256": event_hash, "rules_sha256": hashlib.sha256(config.rules_source).hexdigest(),
                    "admission_decision_id": str(admission.id), "release_trust": "untrusted"}}
            evaluation = evaluate_gate([source.payload, container.payload, deployment.payload, evidence], [],
                required_stages=["source", "container", "deployment", "runtime"], pipeline_run_id=run.external_run_id, config=policy)
            evaluation.update(policy_id="securesphere-runtime-trust", policy_scope="runtime-image-revocation", decision="deny",
                image_digest=workload["image_digest"], commit_hash=run.commit_sha,
                reasons=sorted(set(evaluation["reasons"] + ["correlated_runtime_alert"])))
            record = create_evidence_record(session, evidence_id=evidence_id, pipeline_run_id=run.id, stage="runtime", status="fail",
                findings_count=1, content_sha256=_sha(evidence), tool_name="falco", summary=evidence["summary"], payload=evidence)
            decision = create_policy_decision(session, pipeline_run_id=run.id, policy_id=evaluation["policy_id"],
                policy_version=evaluation["policy_version"], decision="deny", rationale="; ".join(evaluation["reasons"]), details=evaluation)
            for item in (source, container, deployment, record):
                add_evidence_to_policy_decision(session, policy_decision_id=decision.id, evidence_record_id=item.id)
            finalize_policy_decision(session, decision.id)
            create_audit_event(session, event_type="runtime.image_revoked", actor="falco-mtls-collector", pipeline_run_id=run.id,
                evidence_record_id=record.id, policy_decision_id=decision.id,
                details={"image_digest": workload["image_digest"], "commit_hash": run.commit_sha, "pod_uid": workload["pod_uid"],
                         "rule": identity["rule"], "cluster_id": config.cluster_id, "evidence_id": evidence_id})
            return {"accepted": True, "duplicate": False, "evidence_id": evidence_id, "policy_decision_id": str(decision.id),
                    "release_trust": "untrusted", "image_digest": workload["image_digest"], "commit_hash": run.commit_sha}
    except RuntimeAlertRejected:
        raise
    except Exception as exc:
        raise RuntimeVerificationError("Runtime alert could not be persisted or revoke image trust.") from exc


def record_rejected_alert(session, alert, reason):
    """Retain an audit fingerprint without trusting any claimed release or raw command."""
    with session.begin():
        create_audit_event(session, event_type="runtime.alert_uncorrelated", actor="falco-mtls-collector",
            details={"alert_sha256": _sha(alert), "reason": str(reason)[:200]})

"""Dedicated Kubernetes AdmissionReview server; run behind TLS on port 8443.

The API server authenticates with a separately provisioned bearer token via its
admission webhook kubeconfig. This process exposes no pipeline/build endpoints.
"""
import json
import os
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.db.dependencies import get_db_session
from app.services.deployment_verifier import (DeploymentVerificationError, get_deployment_config,
    configured_policy, pod_release, verify_deployment)


app = FastAPI(title="SecureSphere Kubernetes admission", version="1.0.0", docs_url=None, redoc_url=None)


def require_admission_token(authorization: str | None = Header(default=None)):
    token = os.environ.get("SECURESPHERE_ADMISSION_TOKEN", "")
    if len(token) < 32:
        raise HTTPException(503, "Admission authentication is not configured.")
    if authorization is None or not secrets.compare_digest(authorization.encode(), ("Bearer " + token).encode()):
        raise HTTPException(401, "Invalid admission credentials.")


@app.get("/healthz")
def health():
    return {"status": "ok", "version": "1.0.0"}


@app.post("/validate", dependencies=[Depends(require_admission_token)])
async def validate(request: Request, session: Session = Depends(get_db_session)):
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > 128 * 1024:
            raise HTTPException(413, "Admission request exceeds 128 KiB.")
    try:
        review = json.loads(data)
        item = review["request"]
        uid = item["uid"]
        if (review.get("apiVersion") != "admission.k8s.io/v1" or review.get("kind") != "AdmissionReview"
                or not isinstance(uid, str) or not 1 <= len(uid) <= 128
                or type(item.get("dryRun", False)) is not bool):
            raise ValueError("invalid review")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(400, "Invalid AdmissionReview.")
    response = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                "response": {"uid": uid, "allowed": False}}
    try:
        config, policy = get_deployment_config(), configured_policy()
    except Exception as exc:
        raise HTTPException(503, "Admission trust is not configured.") from exc
    try:
        run_id, image, namespace = pod_release(item, config)
    except (DeploymentVerificationError, ValueError, TypeError, AttributeError):
        response["response"]["status"] = {"code": 403,
            "message": "Pod requires an authorized namespace, run annotation and one immutable approved release image for all containers."}
        return response
    try:
        result = verify_deployment(session, run_id=run_id, image=image, namespace=namespace, config=config, policy=policy,
            dry_run=item.get("dryRun", False), actor="kubernetes-admission",
            request_details={"uid": uid, "operation": item["operation"], "name": item.get("name", "")[:253],
                             "subresource": item.get("subResource", "")})
    except Exception as exc:
        # Non-2xx triggers Kubernetes failurePolicy: Fail, including failed audit writes.
        raise HTTPException(503, "Admission verification or persistence is unavailable.") from exc
    allowed = result["policy_decision"] == "allow"
    response["response"].update(allowed=allowed,
        auditAnnotations={"securesphere-decision": result.get("policy_decision_id") or "dry-run",
                          "securesphere-run": run_id})
    if not allowed:
        response["response"]["status"] = {"code": 403, "message": "SecureSphere denied image admission: " +
            ", ".join(result["policy_evaluation"]["reasons"])}
    return response

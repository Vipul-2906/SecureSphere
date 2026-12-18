from datetime import datetime, timedelta, timezone
import os

import pytest

from app.services.deployment_verifier import (DeploymentConfig, DeploymentVerificationError,
    _assess_release, _sha, get_deployment_config, image_digest, pod_release, RUN_ANNOTATION)
from app.services.policy_service import PolicyConfig, evaluate_gate
from deployment_fixtures import make_snapshot, RUN, IMAGE, NAMESPACE


@pytest.fixture
def deployment_policy():
    executable = os.environ.get("SECURESPHERE_TEST_OPA")
    if not executable:
        pytest.skip("Pinned OPA required for deployment authority tests")
    return PolicyConfig(executable)


@pytest.fixture
def snapshot(deployment_policy):
    return make_snapshot(deployment_policy)


@pytest.mark.parametrize("case", ["allow", "tag", "other_digest", "unknown_namespace", "missing_release", "failed_release",
    "partial_run", "missing_evidence", "tampered_evidence", "unfinalized", "denied", "missing_decision",
    "missing_link", "different_policy", "different_input", "wrong_chain", "missing_binding", "stale", "future", "missing_manifest", "no_opa"])
def test_release_requires_complete_finalized_matching_allow(snapshot, deployment_policy, case):
    run, records, decisions, links = snapshot
    image, namespace, now = IMAGE, NAMESPACE, datetime.now(timezone.utc)
    policy = deployment_policy
    if case == "tag": image = "registry.example.test/team/app:latest"
    elif case == "other_digest": image = IMAGE.replace("b" * 64, "f" * 64)
    elif case == "unknown_namespace": namespace = "other"
    elif case == "missing_release": snapshot = (None, [], [], set())
    elif case == "failed_release": run.status = "failed"
    elif case == "partial_run": run.metadata_json["stages"] = ["source", "dependency", "sbom"]
    elif case == "missing_evidence": records.pop()
    elif case == "tampered_evidence": records[0].payload["summary"] = "tampered"
    elif case == "unfinalized": decisions[-1].finalized_at = None
    elif case == "denied": decisions[0].decision = "deny"
    elif case == "missing_decision": decisions.pop(0)
    elif case == "missing_link": links.remove((decisions[-1].id, records[0].id))
    elif case == "different_policy": decisions[-1].details["policy_sha256"] = "f" * 64
    elif case == "different_input": decisions[-1].details["input_sha256"] = "f" * 64
    elif case == "wrong_chain":
        records[-1].payload["details"]["signature_evidence_sha256"] = "f" * 64
        records[-1].content_sha256 = _sha(records[-1].payload)
    elif case == "missing_binding":
        records[2].payload["details"].pop("sbom_sha256")
        records[3].payload["details"].pop("sbom_sha256")
        records[4].payload["details"].pop("sbom_sha256")
        for record in records: record.content_sha256 = _sha(record.payload)
    elif case == "stale": now += timedelta(days=2)
    elif case == "future": now -= timedelta(hours=1)
    elif case == "missing_manifest":
        records[-1].payload["details"]["image_manifest_digest"] = None
        records[-1].content_sha256 = _sha(records[-1].payload)
    elif case == "no_opa": policy = PolicyConfig("missing-opa")
    reasons, _, _ = _assess_release(snapshot, run_id=RUN, image=image, namespace=namespace,
        config=DeploymentConfig((NAMESPACE,)), policy=policy, now=now)
    assert bool(reasons) == (case != "allow"), reasons


@pytest.mark.parametrize("image", ["sha256:" + "b" * 64, "team/app:latest", "registry.test/app:v1@sha256:" + "b" * 64,
    "registry.test/app@sha256:" + "B" * 64, "https://registry.test/app@sha256:" + "b" * 64, "--flag"])
def test_image_aliases_and_local_ids_are_not_registry_digests(image):
    assert image_digest(image) is None


def pod_request():
    return {"operation": "CREATE", "namespace": NAMESPACE,
        "resource": {"group": "", "version": "v1", "resource": "pods"},
        "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"annotations": {RUN_ANNOTATION: RUN}},
                   "spec": {"containers": [{"name": "app", "image": IMAGE}]}}}


@pytest.mark.parametrize("case", ["valid", "empty_group_omitted", "update", "tag", "sidecar", "init", "ephemeral", "missing_run", "namespace", "empty", "subresource"])
def test_pod_inventory_cannot_hide_unapproved_images(case):
    request = pod_request()
    spec = request["object"]["spec"]
    if case == "update": request["operation"] = "UPDATE"
    elif case == "empty_group_omitted": request["resource"].pop("group")
    elif case == "tag": spec["containers"][0]["image"] = "registry.test/app:latest"
    elif case == "sidecar": spec["containers"].append({"name": "hidden", "image": IMAGE.replace("b" * 64, "c" * 64)})
    elif case == "init": spec["initContainers"] = [{"name": "init", "image": "busybox:latest"}]
    elif case == "ephemeral": spec["ephemeralContainers"] = [{"name": "debug", "image": IMAGE}]
    elif case == "missing_run": request["object"]["metadata"]["annotations"] = {}
    elif case == "namespace": request["object"]["metadata"]["namespace"] = "other"
    elif case == "empty": spec["containers"] = []
    elif case == "subresource": request["subResource"] = "binding"
    if case in {"valid", "empty_group_omitted", "update"}:
        assert pod_release(request, DeploymentConfig((NAMESPACE,))) == (RUN, IMAGE, NAMESPACE)
    else:
        with pytest.raises(DeploymentVerificationError):
            pod_release(request, DeploymentConfig((NAMESPACE,)))


def test_deployment_requires_explicit_enablement_namespaces_and_policy(monkeypatch):
    with pytest.raises(DeploymentVerificationError): get_deployment_config()
    monkeypatch.setenv("SECURESPHERE_DEPLOYMENT_ENABLED", "true")
    with pytest.raises(DeploymentVerificationError): get_deployment_config()
    monkeypatch.setenv("SECURESPHERE_DEPLOYMENT_NAMESPACES", NAMESPACE)
    assert get_deployment_config().namespaces == (NAMESPACE,)
    monkeypatch.setenv("SECURESPHERE_DEPLOYMENT_MAX_AGE_MINUTES", "0")
    with pytest.raises(DeploymentVerificationError): get_deployment_config()


def test_rego_cannot_allow_deployment_without_authority(deployment_policy):
    evidence = {"evidence_id": "deployment-fixture", "pipeline_run_id": RUN,
                "stage": "deployment", "status": "pass", "details": {}}
    result = evaluate_gate([evidence], [], required_stages=["deployment"], pipeline_run_id=RUN, config=deployment_policy)
    assert result["decision"] == "deny"
    assert "deployment_authority_missing" in result["reasons"]

import json
import sys

from fastapi.testclient import TestClient
import pytest

from app import admission, main, deployment_cli
from app.db.dependencies import get_db_session
from app.services.deployment_verifier import DeploymentConfig
from deployment_fixtures import RUN, IMAGE, NAMESPACE
from test_deployment_verifier import pod_request


@pytest.fixture
def clients(monkeypatch):
    monkeypatch.setenv("SECURESPHERE_ADMISSION_TOKEN", "x" * 40)
    for module in (admission, main):
        monkeypatch.setattr(module, "get_deployment_config", lambda: DeploymentConfig((NAMESPACE,)))
        monkeypatch.setattr(module, "configured_policy", lambda: object())
        module.app.dependency_overrides[get_db_session] = lambda: object()
    yield TestClient(main.app), TestClient(admission.app)
    for module in (admission, main): module.app.dependency_overrides.clear()


def review():
    request = pod_request()
    request.update(uid="kubernetes-request-123", dryRun=False)
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": request}


def test_preflight_authentication_and_schema(clients, monkeypatch):
    client, _ = clients
    body = {"pipeline_run_id": RUN, "image": IMAGE, "namespace": NAMESPACE}
    assert client.post("/api/v1/deployment/verify", json=body).status_code == 401
    monkeypatch.setattr(main, "verify_deployment", lambda *a, **k: {"policy_decision": "deny"})
    assert client.post("/api/v1/deployment/verify", headers={"X-API-Key": "test-api-key"}, json=body).json()["policy_decision"] == "deny"
    body["evidence"] = {"decision": "allow"}
    assert client.post("/api/v1/deployment/verify", headers={"X-API-Key": "test-api-key"}, json=body).status_code == 422


@pytest.mark.parametrize("allowed", [True, False])
def test_admission_response_copies_uid_and_preserves_denial(clients, monkeypatch, allowed):
    _, client = clients
    calls = []
    def verify(*a, **kwargs):
        calls.append(kwargs)
        return {"policy_decision": "allow" if allowed else "deny", "policy_decision_id": "db-decision",
                "policy_evaluation": {"reasons": [] if allowed else ["image_digest_not_approved"]}}
    monkeypatch.setattr(admission, "verify_deployment", verify)
    response = client.post("/validate", headers={"Authorization": "Bearer " + "x" * 40}, json=review())
    assert response.status_code == 200
    assert response.json()["response"]["uid"] == review()["request"]["uid"]
    assert response.json()["response"]["allowed"] is allowed
    assert calls[0]["actor"] == "kubernetes-admission"


def test_webhook_requires_separate_bearer_and_fails_on_database_error(clients, monkeypatch):
    _, client = clients
    assert client.post("/validate", json=review()).status_code == 401
    assert client.post("/validate", headers={"X-API-Key": "test-api-key"}, json=review()).status_code == 401
    def unavailable(*a, **kw): raise RuntimeError("private database detail")
    monkeypatch.setattr(admission, "verify_deployment", unavailable)
    response = client.post("/validate", headers={"Authorization": "Bearer " + "x" * 40}, json=review())
    assert response.status_code == 503
    assert "private" not in response.text


def test_webhook_dry_run_and_oversized_input(clients, monkeypatch):
    _, client = clients
    body = review()
    body["request"]["dryRun"] = True
    def verify(*a, **kw):
        assert kw["dry_run"] is True
        return {"policy_decision": "allow"}
    monkeypatch.setattr(admission, "verify_deployment", verify)
    headers = {"Authorization": "Bearer " + "x" * 40}
    assert client.post("/validate", headers=headers, json=body).json()["response"]["allowed"]
    assert client.post("/validate", headers=headers, content=b"x" * (128 * 1024 + 1)).status_code == 413
    body["request"]["dryRun"] = "false"
    assert client.post("/validate", headers=headers, json=body).status_code == 400


@pytest.mark.parametrize("operation", ["CREATE", "UPDATE"])
def test_webhook_denies_unapproved_init_container_without_lookup(clients, monkeypatch, operation):
    _, client = clients
    body = review()
    body["request"]["operation"] = operation
    body["request"]["object"]["spec"]["initContainers"] = [{"name": "bad", "image": "busybox:latest"}]
    monkeypatch.setattr(admission, "verify_deployment", lambda *a, **k: pytest.fail("unsafe inventory must not authorize"))
    assert client.post("/validate", headers={"Authorization": "Bearer " + "x" * 40}, json=body).json()["response"]["allowed"] is False


def test_cli_deny_never_invokes_kubectl(tmp_path, monkeypatch):
    manifest = tmp_path / "deployment.json"
    manifest.write_text(json.dumps({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"namespace": NAMESPACE},
        "spec": {"template": pod_request()["object"]}}))
    output = tmp_path / "result.json"
    monkeypatch.setattr(sys, "argv", ["cli", "--manifest", str(manifest), "--output", str(output), "--apply",
        "--kubeconfig", str(tmp_path / "kubeconfig"), "--context", "kind-test"])
    monkeypatch.setattr(deployment_cli, "get_deployment_config", lambda: DeploymentConfig((NAMESPACE,)))
    monkeypatch.setattr(deployment_cli, "configured_policy", lambda: object())
    class Session:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(deployment_cli, "get_session_factory", lambda: Session)
    monkeypatch.setattr(deployment_cli, "verify_deployment", lambda *a, **k: {"policy_decision": "deny", "deployment_executed": False})
    monkeypatch.setattr(deployment_cli.subprocess, "run", lambda *a, **k: pytest.fail("denied release must never reach Kubernetes"))
    assert deployment_cli.main() == 1
    assert json.loads(output.read_text())["deployment_executed"] is False


def test_cli_submission_uses_explicit_context_and_the_checked_snapshot(tmp_path, monkeypatch):
    manifest, output = tmp_path / "deployment.json", tmp_path / "result.json"
    content = json.dumps({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"namespace": NAMESPACE},
                         "spec": {"template": pod_request()["object"]}}).encode()
    manifest.write_bytes(content)
    monkeypatch.setattr(sys, "argv", ["cli", "--manifest", str(manifest), "--output", str(output), "--apply",
        "--kubeconfig", str(tmp_path / "kubeconfig"), "--context", "kind-test"])
    monkeypatch.setattr(deployment_cli, "get_deployment_config", lambda: DeploymentConfig((NAMESPACE,)))
    monkeypatch.setattr(deployment_cli, "configured_policy", lambda: object())
    class Session:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(deployment_cli, "get_session_factory", lambda: Session)
    def verify(*a, **k):
        manifest.write_text("changed after validation")
        return {"policy_decision": "allow", "deployment_executed": False}
    monkeypatch.setattr(deployment_cli, "verify_deployment", verify)
    monkeypatch.setattr(deployment_cli.shutil, "which", lambda _: "kubectl")
    commands = []
    def submit(command, **kwargs):
        commands.append(command)
        assert kwargs["input"] == content
        assert command[command.index("--context") + 1] == "kind-test"
        return type("Process", (), {"returncode": 0})()
    monkeypatch.setattr(deployment_cli.subprocess, "run", submit)
    assert deployment_cli.main() == 0
    assert "--dry-run=server" in commands[0] and "--dry-run=server" not in commands[1]
    result = json.loads(output.read_text())
    assert result["deployment_submitted"] is True and result["deployment_executed"] is False

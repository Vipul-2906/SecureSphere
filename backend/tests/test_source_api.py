from fastapi.testclient import TestClient

import app.main as main_module


client = TestClient(main_module.app, headers={"X-API-Key": "test-api-key"})


def test_source_verification_requires_configuration(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_SOURCE_REPO", raising=False)

    response = client.post("/api/v1/source/verify")

    assert response.status_code == 503
    assert "SECURESPHERE_SOURCE_REPO" in response.json()["detail"]


def test_source_verification_returns_structured_evidence(monkeypatch):
    monkeypatch.setenv(
        "SECURESPHERE_SOURCE_REPO",
        "/tmp/secure-test-repository",
    )

    expected = {
        "evidence_id": "source-test001",
        "pipeline_run_id": "run-test001",
        "stage": "source",
        "status": "warn",
        "tool_name": "git+gitleaks",
        "findings_count": 0,
        "summary": "Test result",
        "policy_decision": "not_evaluated",
        "details": {
            "signature_status": "unsigned",
            "working_tree_status": "clean",
        },
    }

    def fake_verifier(repo_path, require_signed_commits=False):
        return expected

    monkeypatch.setattr(
        main_module,
        "verify_source_repository",
        fake_verifier,
    )

    response = client.post("/api/v1/source/verify")

    assert response.status_code == 200
    assert response.json()["stage"] == "source"
    assert response.json()["status"] == "warn"
    assert response.json()["findings_count"] == 0
    assert response.json()["policy_decision"] == "not_evaluated"

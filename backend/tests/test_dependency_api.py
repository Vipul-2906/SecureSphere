from fastapi.testclient import TestClient

import app.main as main_module

client = TestClient(main_module.app, headers={"X-API-Key": "test-api-key"})


def test_dependency_verification_requires_configuration(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_DEPENDENCY_LOCKFILE", raising=False)

    response = client.post("/api/v1/dependency/verify")

    assert response.status_code == 503
    assert "SECURESPHERE_DEPENDENCY_LOCKFILE" in response.json()["detail"]


def test_dependency_verification_returns_structured_evidence(monkeypatch):
    monkeypatch.setenv(
        "SECURESPHERE_DEPENDENCY_LOCKFILE",
        "/app/requirements.txt",
    )
    monkeypatch.setenv(
        "SECURESPHERE_OSV_SCANNER",
        "/usr/local/bin/osv-scanner",
    )

    expected = {
        "evidence_id": "dependency-test001",
        "pipeline_run_id": "run-test001",
        "stage": "dependency",
        "status": "pass",
        "tool_name": "osv-scanner",
        "findings_count": 0,
        "summary": "Scanned 20 package(s); 0 known vulnerability group(s).",
        "policy_decision": "not_evaluated",
        "details": {"packages_scanned": 20, "findings": []},
    }

    def fake_verifier(lockfile_path, scanner_path=None):
        assert lockfile_path.as_posix() == "/app/requirements.txt"
        assert scanner_path == "/usr/local/bin/osv-scanner"
        return expected

    monkeypatch.setattr(
        main_module,
        "verify_dependency_lockfile",
        fake_verifier,
    )

    response = client.post("/api/v1/dependency/verify")

    assert response.status_code == 200
    assert response.json() == expected


def test_dependency_scanner_failure_returns_503(monkeypatch):
    monkeypatch.setenv(
        "SECURESPHERE_DEPENDENCY_LOCKFILE",
        "/app/requirements.txt",
    )

    def failing_verifier(lockfile_path, scanner_path=None):
        raise main_module.DependencyVerificationError(
            "OSV-Scanner failed."
        )

    monkeypatch.setattr(
        main_module,
        "verify_dependency_lockfile",
        failing_verifier,
    )

    response = client.post("/api/v1/dependency/verify")

    assert response.status_code == 503
    assert response.json()["detail"] == "OSV-Scanner failed."

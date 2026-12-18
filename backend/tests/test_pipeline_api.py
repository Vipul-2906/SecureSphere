import pytest
from fastapi.testclient import TestClient

import app.main as main_module

from app.db.dependencies import get_db_session
from app.services.pipeline_service import PipelineExecutionError


client = TestClient(main_module.app, headers={"X-API-Key": "test-api-key"})


@pytest.fixture(autouse=True)
def override_database_session():
    fake_session = object()

    def provide_session():
        yield fake_session

    main_module.app.dependency_overrides[get_db_session] = provide_session

    yield fake_session

    main_module.app.dependency_overrides.pop(get_db_session, None)


def test_pipeline_verification_requires_both_configured_paths(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_SOURCE_REPO", raising=False)
    monkeypatch.delenv("SECURESPHERE_DEPENDENCY_LOCKFILE", raising=False)

    response = client.post("/api/v1/pipeline/verify")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "SECURESPHERE_SOURCE_REPO" in detail
    assert "SECURESPHERE_DEPENDENCY_LOCKFILE" in detail


def test_pipeline_verification_uses_only_server_configuration(
    monkeypatch,
    override_database_session,
):
    monkeypatch.setenv(
        "SECURESPHERE_SOURCE_REPO",
        "/srv/securesphere/source",
    )
    monkeypatch.setenv(
        "SECURESPHERE_DEPENDENCY_LOCKFILE",
        "/srv/securesphere/source/requirements.txt",
    )
    monkeypatch.setenv("SECURESPHERE_REQUIRE_SIGNED_COMMITS", "true")
    monkeypatch.setenv(
        "SECURESPHERE_OSV_SCANNER",
        "/usr/local/bin/osv-scanner",
    )
    monkeypatch.setenv("SECURESPHERE_SYFT", "/usr/local/bin/syft")

    expected = {
        "pipeline_run_id": "run-api-test001",
        "status": "completed",
        "policy_decision": "not_evaluated",
        "evidence": [],
        "evidence_count": 0,
        "stage_errors": [],
    }
    calls = {}

    def fake_pipeline(session, **kwargs):
        calls["session"] = session
        calls.update(kwargs)
        return expected

    monkeypatch.setattr(
        main_module,
        "run_verification_pipeline",
        fake_pipeline,
    )

    # Client-supplied paths must not override server configuration.
    response = client.post(
        "/api/v1/pipeline/verify",
        json={
            "source_repo": "/etc",
            "dependency_lockfile": "/etc/passwd",
        },
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert calls["session"] is override_database_session
    assert calls["source_repo"].as_posix() == "/srv/securesphere/source"
    assert calls["dependency_lockfile"].as_posix() == (
        "/srv/securesphere/source/requirements.txt"
    )
    assert calls["require_signed_commits"] is True
    assert calls["scanner_path"] == "/usr/local/bin/osv-scanner"
    assert calls["syft_path"] == "/usr/local/bin/syft"


def test_pipeline_verification_reports_persistence_failure(monkeypatch):
    monkeypatch.setenv(
        "SECURESPHERE_SOURCE_REPO",
        "/srv/securesphere/source",
    )
    monkeypatch.setenv(
        "SECURESPHERE_DEPENDENCY_LOCKFILE",
        "/srv/securesphere/source/requirements.txt",
    )

    def fail_persistence(session, **kwargs):
        raise PipelineExecutionError("internal database details")

    monkeypatch.setattr(
        main_module,
        "run_verification_pipeline",
        fail_persistence,
    )

    response = client.post("/api/v1/pipeline/verify")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Pipeline verification could not complete safely or persist evidence."
    )
    assert "internal database details" not in response.text

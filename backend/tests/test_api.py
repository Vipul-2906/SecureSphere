from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app, headers={"X-API-Key": "test-api-key"})


def valid_evidence():
    return {
        "evidence_id": "ev-001",
        "pipeline_run_id": "run-001",
        "stage": "source",
        "status": "pass",
        "tool_name": "manual-test",
        "findings_count": 0,
        "summary": "Initial test evidence",
    }


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["service"] == "SecureSphere API"
    assert response.json()["status"] == "ok"


def test_valid_evidence_is_accepted():
    response = client.post(
        "/api/v1/evidence/validate",
        json=valid_evidence(),
    )

    assert response.status_code == 200
    assert response.json()["schema_validation"] == "passed"
    assert response.json()["policy_decision"] == "not_evaluated"


def test_invalid_stage_is_rejected():
    payload = valid_evidence()
    payload["stage"] = "unknown"

    response = client.post(
        "/api/v1/evidence/validate",
        json=payload,
    )

    assert response.status_code == 422


def test_unexpected_field_is_rejected():
    payload = valid_evidence()
    payload["release_approved"] = True

    response = client.post(
        "/api/v1/evidence/validate",
        json=payload,
    )

    assert response.status_code == 422


def test_negative_findings_count_is_rejected():
    payload = valid_evidence()
    payload["findings_count"] = -1

    response = client.post(
        "/api/v1/evidence/validate",
        json=payload,
    )

    assert response.status_code == 422

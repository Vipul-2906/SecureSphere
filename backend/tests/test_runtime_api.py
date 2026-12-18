import json
import ssl
import sys

from fastapi.testclient import TestClient
import pytest

from app import runtime, runtime_server, main
from app.db.dependencies import get_db_session
from app.services.runtime_verifier import RuntimeAlertRejected
from runtime_fixtures import alert_and_pod


@pytest.fixture
def collector(monkeypatch):
    runtime.app.dependency_overrides[get_db_session] = lambda: object()
    monkeypatch.setattr(runtime, "get_runtime_config", lambda: object())
    monkeypatch.setattr(runtime, "configured_policy", lambda: object())
    yield TestClient(runtime.app, base_url="https://collector")
    runtime.app.dependency_overrides.clear()


def test_collector_rejects_plain_http_even_with_forwarded_header(collector):
    with TestClient(runtime.app) as client:
        assert client.post("/events", headers={"X-Forwarded-Proto": "https"}, json={}).status_code == 403


def test_collector_only_acknowledges_persisted_alerts(collector, monkeypatch):
    monkeypatch.setattr(runtime, "ingest_runtime_alert", lambda *a, **k: {"accepted": True, "release_trust": "untrusted"})
    assert collector.post("/events", json=alert_and_pod()[0]).json()["release_trust"] == "untrusted"
    def unavailable(*a, **k): raise RuntimeError("private database URL")
    monkeypatch.setattr(runtime, "ingest_runtime_alert", unavailable)
    response = collector.post("/events", json=alert_and_pod()[0])
    assert response.status_code == 503 and "private" not in response.text


def test_uncorrelated_alert_requires_audit_storage(collector, monkeypatch):
    def rejected(*a, **k): raise RuntimeAlertRejected("unmatched workload")
    monkeypatch.setattr(runtime, "ingest_runtime_alert", rejected)
    calls = []
    monkeypatch.setattr(runtime, "record_rejected_alert", lambda *a: calls.append(a))
    assert collector.post("/events", json=alert_and_pod()[0]).status_code == 422
    assert len(calls) == 1
    def unavailable(*a): raise RuntimeError()
    monkeypatch.setattr(runtime, "record_rejected_alert", unavailable)
    assert collector.post("/events", json=alert_and_pod()[0]).status_code == 503


@pytest.mark.parametrize("body,status", [(b'{"x":1,"x":2}',400),(b'{"x":NaN}',400),(b'x' * (128 * 1024 + 1),413)])
def test_collector_rejects_ambiguous_or_oversized_json(collector, body, status):
    assert collector.post("/events", content=body).status_code == status


def test_runtime_entrypoint_requires_client_certificates_and_disables_proxy_headers(tmp_path, monkeypatch):
    files = [tmp_path / name for name in ["tls.crt", "tls.key", "ca.crt"]]
    for path in files: path.write_text("test-placeholder")
    monkeypatch.setattr(sys, "argv", ["server", "--certificate", str(files[0]), "--private-key", str(files[1]), "--client-ca", str(files[2])])
    for name in ("get_runtime_config", "configured_policy", "get_database_url"):
        monkeypatch.setattr(runtime_server, name, lambda: object())
    captured = {}
    monkeypatch.setattr(runtime_server.uvicorn, "run", lambda *a, **kw: captured.update(kw))
    runtime_server.main()
    assert captured["ssl_cert_reqs"] == ssl.CERT_REQUIRED
    assert captured["proxy_headers"] is False and captured["access_log"] is False


def test_trust_query_requires_api_key_and_does_not_invent_a_trusted_state(monkeypatch):
    from app.services import runtime_verifier
    main.app.dependency_overrides[get_db_session] = lambda: object()
    try:
        client = TestClient(main.app)
        image = "registry.test/app@sha256:" + "b" * 64
        assert client.get("/api/v1/runtime/trust", params={"image": image}).status_code == 401
        monkeypatch.setattr(runtime_verifier, "image_is_revoked", lambda *a: False)
        response = client.get("/api/v1/runtime/trust", params={"image": image}, headers={"X-API-Key":"test-api-key"})
        assert response.json()["release_trust"] == "not_revoked" and response.json()["sensor_coverage"] == "not_assessed"
    finally:
        main.app.dependency_overrides.clear()

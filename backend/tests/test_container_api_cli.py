import json
import sys
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from app import main, container_cli


@pytest.mark.parametrize("outcome", ["allow", "deny", "error"])
def test_container_cli_enforces_verdict_and_sanitizes_errors(tmp_path, monkeypatch, outcome):
    output = tmp_path / "result.json"
    monkeypatch.setattr(sys, "argv", ["container_cli", "--artifact-directory", str(tmp_path / "release"),
        "--expected-run-id", "run-0123456789ab", "--expected-commit", "a" * 40, "--output", str(output)])
    runner = MagicMock(return_value={"policy_decision": outcome})
    if outcome == "error": runner.side_effect = RuntimeError("private scanner diagnostics")
    monkeypatch.setattr(container_cli, "verify_configured_release", runner)
    assert container_cli.main() == (0 if outcome == "allow" else 1)
    assert json.loads(output.read_text())["policy_decision"] == ("deny" if outcome == "error" else outcome)
    assert "private scanner" not in output.read_text()


@pytest.mark.parametrize("outcome", ["allow", "deny", "error"])
def test_container_api_uses_only_server_config_and_returns_gate_verdict(tmp_path, monkeypatch, outcome):
    monkeypatch.setenv("SECURESPHERE_SIGNED_ARTIFACT_DIR", str(tmp_path))
    monkeypatch.setenv("SECURESPHERE_EXPECTED_BUILD_RUN", "run-0123456789ab")
    monkeypatch.setenv("SECURESPHERE_EXPECTED_BUILD_COMMIT", "a" * 40)
    runner = MagicMock(return_value={"policy_decision": outcome})
    if outcome == "error": runner.side_effect = RuntimeError("private scanner diagnostics")
    monkeypatch.setattr(main, "verify_configured_release", runner)
    response = TestClient(main.app).post("/api/v1/container/verify", headers={"X-API-Key": "test-api-key"})
    assert response.status_code == (503 if outcome == "error" else 200)
    assert "private scanner" not in response.text
    runner.assert_called_once_with(tmp_path, "run-0123456789ab", "a" * 40)


def test_container_api_requires_configured_signed_release(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_SIGNED_ARTIFACT_DIR", raising=False)
    response = TestClient(main.app).post("/api/v1/container/verify", headers={"X-API-Key": "test-api-key"})
    assert response.status_code == 503

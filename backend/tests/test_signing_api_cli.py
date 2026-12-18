import json
import sys
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app import main, signing_cli
from app.services.signing_verifier import SigningVerificationError


def test_signing_api_requires_server_configuration(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_SIGNED_ARTIFACT_DIR", raising=False)
    response = TestClient(main.app).post("/api/v1/signing/verify", headers={"X-API-Key": "test-api-key"})
    assert response.status_code == 503


@pytest.mark.parametrize("status", ["pass", "fail", "error"])
def test_signing_api_uses_configured_paths_and_expected_identity(tmp_path, monkeypatch, status):
    monkeypatch.setenv("SECURESPHERE_SIGNED_ARTIFACT_DIR", str(tmp_path))
    monkeypatch.setenv("SECURESPHERE_EXPECTED_BUILD_RUN", "run-0123456789ab")
    monkeypatch.setenv("SECURESPHERE_EXPECTED_BUILD_COMMIT", "a" * 40)
    monkeypatch.setattr(main, "get_trust_config", lambda: "configured-trust")
    runner = MagicMock(return_value={"status": status})
    if status == "error":
        runner.side_effect = SigningVerificationError("private storage/key path")
    monkeypatch.setattr(main, "verify_signed_build", runner)
    response = TestClient(main.app).post("/api/v1/signing/verify", headers={"X-API-Key": "test-api-key"})
    assert response.status_code == (503 if status == "error" else 200)
    assert "private storage" not in response.text
    runner.assert_called_once_with(tmp_path, config="configured-trust", expected_run_id="run-0123456789ab", expected_commit="a" * 40)


@pytest.mark.parametrize("status", ["pass", "fail", "error"])
def test_verification_cli_writes_result_and_blocks_failed_artifacts(tmp_path, monkeypatch, status):
    output = tmp_path / "result.json"
    monkeypatch.setattr(sys, "argv", ["signing_cli", "--artifact-directory", str(tmp_path / "release"),
        "--expected-run-id", "run-0123456789ab", "--expected-commit", "a" * 40, "--output", str(output)])
    monkeypatch.setattr(signing_cli, "get_trust_config", lambda: "configured-trust")
    runner = MagicMock(return_value={"status": status})
    if status == "error":
        runner.side_effect = SigningVerificationError("private key material")
    monkeypatch.setattr(signing_cli, "verify_signed_build", runner)
    assert signing_cli.main() == (0 if status == "pass" else 1)
    result = json.loads(output.read_text())
    assert result["status"] == ("fail" if status == "error" else status)
    assert "private key material" not in output.read_text()

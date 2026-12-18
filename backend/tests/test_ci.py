import json
from unittest.mock import MagicMock

import pytest
from app import ci


@pytest.mark.parametrize("status,exit_code", [("completed", 0), ("failed", 1)])
def test_ci_exit_status_and_evidence(tmp_path, monkeypatch, status, exit_code):
    output = tmp_path / "evidence.json"
    monkeypatch.setattr("sys.argv", ["securesphere-ci", "--output", str(output)])
    monkeypatch.setenv("SECURESPHERE_SOURCE_REPO", str(tmp_path))
    monkeypatch.setenv("SECURESPHERE_DEPENDENCY_LOCKFILE", str(tmp_path / "requirements.txt"))
    monkeypatch.setattr(ci, "get_session_factory", lambda: MagicMock())
    monkeypatch.setattr(ci, "run_verification_pipeline", lambda *a, **kw: {"status": status})
    assert ci.main() == exit_code
    assert json.loads(output.read_text())["status"] == status


def test_ci_failure_does_not_leak_credentials(tmp_path, monkeypatch):
    output = tmp_path / "evidence.json"
    monkeypatch.setattr("sys.argv", ["securesphere-ci", "--output", str(output)])
    def fail():
        raise RuntimeError("postgres://secret-password")
    monkeypatch.setattr(ci, "get_session_factory", fail)
    assert ci.main() == 1
    assert "secret-password" not in output.read_text()

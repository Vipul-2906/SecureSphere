import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import source_verifier, sbom_verifier, pipeline_service


@pytest.mark.parametrize("endpoint", ["source/verify", "dependency/verify", "pipeline/verify", "evidence/validate", "signing/verify", "container/verify"])
def test_api_rejects_missing_and_wrong_keys(endpoint):
    client = TestClient(app)
    assert client.post(f"/api/v1/{endpoint}").status_code == 401
    assert client.post(f"/api/v1/{endpoint}", headers={"X-API-Key": "wrong"}).status_code == 401


def test_api_fails_closed_without_key_configuration(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_API_KEY")
    client = TestClient(app)
    assert client.post("/api/v1/source/verify").status_code == 503
    assert client.get("/health").status_code == 200


def test_pipeline_missing_database_is_service_unavailable(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_DATABASE_URL", raising=False)
    result = TestClient(app).post("/api/v1/pipeline/verify", headers={"X-API-Key": "test-api-key"})
    assert result.status_code == 503
    assert "Database" in result.json()["detail"]


@pytest.mark.parametrize("report_exists", [True, False])
def test_gitleaks_uses_platform_rules_and_requires_report(tmp_path, monkeypatch, report_exists):
    monkeypatch.setattr(source_verifier.shutil, "which", lambda _: "gitleaks")
    def run(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "8.30.1", "")
        assert "--ignore-gitleaks-allow" in command
        config = Path(command[command.index("--config") + 1])
        ignore = Path(command[command.index("--gitleaks-ignore-path") + 1])
        assert "useDefault = true" in config.read_text()
        assert ignore.read_text() == ""
        assert not config.is_relative_to(tmp_path)
        if report_exists:
            Path(command[command.index("--report-path") + 1]).write_text("[]")
        return subprocess.CompletedProcess(command, 0, "", "")
    monkeypatch.setattr(source_verifier.subprocess, "run", run)
    if report_exists:
        assert source_verifier._run_gitleaks(tmp_path)["findings_count"] == 0
    else:
        with pytest.raises(source_verifier.SourceVerificationError, match="produce a report"):
            source_verifier._run_gitleaks(tmp_path)


def test_requirements_extras_hashes_markers_and_includes(tmp_path):
    included = tmp_path / "base.txt"
    included.write_text("foo[extra]==1.2 \\\n    --hash=sha256:" + "a" * 64 + "\n")
    lock = tmp_path / "requirements.txt"
    lock.write_text('-r base.txt\nbar==2.0 ; python_version < "1"\n')
    assert sbom_verifier._parse_pinned_requirements(lock) == {"foo": "1.2"}


@pytest.mark.parametrize("entry", ["-r requirements.txt", "-r ../outside.txt", "foo==1.*", "foo @ https://example.com/foo.whl"])
def test_requirements_reject_unsafe_inputs(tmp_path, entry):
    lock = tmp_path / "requirements.txt"
    lock.write_text(entry)
    with pytest.raises(sbom_verifier.SBOMVerificationError):
        sbom_verifier._parse_pinned_requirements(lock)


def test_independent_inventory_detects_incomplete_lockfile(tmp_path):
    for name in ("fastapi", "starlette"):
        directory = tmp_path / f"{name}-1.0.dist-info"
        directory.mkdir()
        (directory / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
    result = sbom_verifier._validate_installed_inventory({"fastapi": "1.0"}, tmp_path)
    assert result["unlisted_installed_packages"] == ["starlette"]
    assert result["findings_count"] == 1
    assert sbom_verifier._validate_installed_inventory({"fastapi": "1.0", "starlette": "1.0"}, tmp_path)["findings_count"] == 0


def test_pipeline_input_validation_with_real_git(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    lock = repo / "requirements.txt"
    lock.write_text("foo==1.0\n")
    git("add", ".")
    git("-c", "commit.gpgsign=false", "commit", "-m", "fixture")
    result = pipeline_service._validate_pipeline_inputs(repo, lock)
    assert result["commit_hash"] == git("rev-parse", "HEAD").stdout.strip()
    outside = tmp_path / "requirements.txt"
    outside.write_text("foo==1.0\n")
    with pytest.raises(pipeline_service.PipelineExecutionError):
        pipeline_service._validate_pipeline_inputs(repo, outside)
    lock.write_text("foo==2.0\n")
    with pytest.raises(pipeline_service.PipelineExecutionError):
        pipeline_service._validate_pipeline_inputs(repo, lock)

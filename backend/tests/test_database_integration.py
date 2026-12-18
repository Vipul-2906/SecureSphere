"""Run only against a disposable migrated PostgreSQL database.

Set SECURESPHERE_TEST_DATABASE_URL to enable. All probes roll back.
"""
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from pathlib import Path
from app.services import pipeline_service
from app.services.build_verifier import BuildConfig
from app.services.signing_verifier import SigningConfig, TrustConfig
from app.services.policy_service import PolicyConfig


@pytest.fixture
def connection():
    url = os.environ.get("SECURESPHERE_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Disposable PostgreSQL test database not configured")
    engine = create_engine(url)
    with engine.connect() as conn:
        transaction = conn.begin()
        yield conn
        transaction.rollback()
    engine.dispose()


@pytest.mark.parametrize("table", ["pipeline_runs", "evidence_records", "audit_events", "policy_decisions", "policy_decision_evidence"])
def test_database_rejects_truncate(connection, table):
    with pytest.raises(DBAPIError):
        with connection.begin_nested():
            connection.execute(text(f"TRUNCATE {table} CASCADE"))


def test_run_identity_and_terminal_state_are_immutable(connection):
    run_id = uuid4()
    connection.execute(text("INSERT INTO pipeline_runs (id,external_run_id,commit_sha) VALUES (:id,:external,:sha)"),
                       {"id": run_id, "external": str(run_id), "sha": "a" * 40})
    for change in ("commit_sha = 'tampered'", "repository = 'other'", "status = 'completed'"):
        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(text(f"UPDATE pipeline_runs SET {change} WHERE id=:id"), {"id": run_id})
    connection.execute(text("UPDATE pipeline_runs SET status='running', started_at=now() WHERE id=:id"), {"id": run_id})
    connection.execute(text("UPDATE pipeline_runs SET status='failed', completed_at=now() WHERE id=:id"), {"id": run_id})
    for statement in ("UPDATE pipeline_runs SET status='running' WHERE id=:id", "DELETE FROM pipeline_runs WHERE id=:id"):
        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(text(statement), {"id": run_id})


@pytest.mark.parametrize("stage_count", [3, 4, 5])
def test_pipeline_transaction_and_evidence_protection(connection, monkeypatch, tmp_path, stage_count):
    build_enabled = stage_count >= 4
    monkeypatch.setattr(pipeline_service, "_validate_pipeline_inputs", lambda *a: {"commit_hash": "a" * 40})
    def verifier(stage):
        def run(*args, **kwargs):
            return {"evidence_id": str(uuid4()), "pipeline_run_id": kwargs["pipeline_run_id"],
                    "stage": stage, "status": "fail" if stage == "source" and not build_enabled else "pass",
                    "findings_count": 1 if stage == "source" and not build_enabled else 0,
                    "tool_name": "integration-fixture", "summary": "Controlled fixture",
                    "details": {"commit_hash": "a" * 40, "sbom_sha256": "b" * 64}}
        return run
    monkeypatch.setattr(pipeline_service, "verify_source_repository", verifier("source"))
    monkeypatch.setattr(pipeline_service, "verify_dependency_lockfile", verifier("dependency"))
    monkeypatch.setattr(pipeline_service, "verify_dependency_sbom", verifier("sbom"))
    if build_enabled:
        monkeypatch.setattr(pipeline_service, "get_build_config", lambda: BuildConfig("sha256:" + "c" * 64, tmp_path))
        monkeypatch.setattr(pipeline_service, "verify_secure_build", verifier("build"))
    if stage_count == 5:
        monkeypatch.setattr(pipeline_service, "get_signing_config", lambda: SigningConfig(TrustConfig(tmp_path / "trusted.pub"), tmp_path / "private.key"))
        monkeypatch.setattr(pipeline_service, "sign_build_artifacts", lambda build, **kw: verifier("signing")(pipeline_run_id=build["pipeline_run_id"]))
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        result = pipeline_service.run_verification_pipeline(session, source_repo=Path("repo"), dependency_lockfile=Path("requirements.txt"))
    assert result["status"] == ("completed" if build_enabled else "failed")
    run = connection.execute(text("SELECT id,status FROM pipeline_runs WHERE external_run_id=:id"), {"id": result["pipeline_run_id"]}).one()
    assert run.status == result["status"]
    records = connection.execute(text("SELECT payload,content_sha256 FROM evidence_records WHERE pipeline_run_id=:id"), {"id": run.id}).all()
    assert len(records) == stage_count
    assert all(pipeline_service._canonical_evidence_digest(row.payload) == row.content_sha256 for row in records)
    for table in ("evidence_records", "audit_events"):
        for statement in (f"DELETE FROM {table} WHERE pipeline_run_id=:id", f"UPDATE {table} SET created_at=now() WHERE pipeline_run_id=:id"):
            with pytest.raises(DBAPIError):
                with connection.begin_nested():
                    connection.execute(text(statement), {"id": run.id})


@pytest.mark.parametrize("denied", [False, True])
def test_real_rego_decisions_are_linked_finalized_and_immutable(connection, monkeypatch, denied):
    executable = os.environ.get("SECURESPHERE_TEST_OPA")
    if not executable:
        pytest.skip("Pinned OPA required for policy persistence integration")
    monkeypatch.setattr(pipeline_service, "get_policy_config", lambda: PolicyConfig(executable))
    monkeypatch.setattr(pipeline_service, "_validate_pipeline_inputs", lambda *a: {"commit_hash": "a" * 40})
    def verifier(name):
        def run(*args, **kwargs):
            return {"evidence_id": str(uuid4()), "pipeline_run_id": kwargs["pipeline_run_id"], "stage": name,
                    "status": "fail" if denied else "pass", "tool_name": "controlled-fixture", "summary": "Fixture",
                    "findings_count": int(denied), "details": {"commit_hash": "a" * 40}}
        return run
    for name, function in [("source", "verify_source_repository"), ("dependency", "verify_dependency_lockfile"), ("sbom", "verify_dependency_sbom")]:
        monkeypatch.setattr(pipeline_service, function, verifier(name))
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        result = pipeline_service.run_verification_pipeline(session, source_repo=Path("repo"), dependency_lockfile=Path("requirements.txt"))
    assert result["policy_decision"] == ("deny" if denied else "allow")
    rows = connection.execute(text("SELECT p.id,p.finalized_at,p.details FROM policy_decisions p JOIN pipeline_runs r ON p.pipeline_run_id=r.id WHERE r.external_run_id=:run"), {"run": result["pipeline_run_id"]}).all()
    assert len(rows) == (1 if denied else 3)
    assert all(row.finalized_at is not None for row in rows)
    links = connection.execute(text("SELECT count(*) FROM policy_decision_evidence pe JOIN policy_decisions p ON p.id=pe.policy_decision_id JOIN pipeline_runs r ON p.pipeline_run_id=r.id WHERE r.external_run_id=:run"), {"run": result["pipeline_run_id"]}).scalar_one()
    assert links == (1 if denied else 6)
    for row in rows:
        assert row.details in result["policy_evaluations"]
        for statement in ["UPDATE policy_decisions SET rationale='changed' WHERE id=:id", "DELETE FROM policy_decisions WHERE id=:id"]:
            with pytest.raises(DBAPIError):
                with connection.begin_nested(): connection.execute(text(statement), {"id": row.id})

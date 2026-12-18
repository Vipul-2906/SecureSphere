"""Real PostgreSQL and real OPA integration; verification authority is controlled."""
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.services import deployment_verifier as service
from app.services.policy_service import PolicyConfig
from deployment_fixtures import make_snapshot, persist_snapshot, RUN, IMAGE, NAMESPACE


@pytest.fixture
def database():
    url, executable = os.environ.get("SECURESPHERE_TEST_DATABASE_URL"), os.environ.get("SECURESPHERE_TEST_OPA")
    if not url or not executable:
        pytest.skip("Disposable PostgreSQL and pinned OPA are required")
    engine = create_engine(url)
    with engine.connect() as connection:
        outer = connection.begin()
        policy = PolicyConfig(executable)
        with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
            with session.begin(): persist_snapshot(session, make_snapshot(policy))
        yield connection, policy
        outer.rollback()
    engine.dispose()


@pytest.mark.parametrize("case", ["allow", "deny", "dry_run", "unknown_release"])
def test_admission_records_are_atomic_and_linked(database, case):
    connection, policy = database
    image = IMAGE if case != "deny" else IMAGE.replace("b" * 64, "f" * 64)
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        result = service.verify_deployment(session, run_id=RUN if case != "unknown_release" else "run-not-present",
            image=image, namespace=NAMESPACE, config=service.DeploymentConfig((NAMESPACE,)), policy=policy, dry_run=case == "dry_run")
    assert result["policy_decision"] == ("deny" if case in {"deny", "unknown_release"} else "allow")
    expected = 0 if case in {"dry_run", "unknown_release"} else 1
    assert connection.execute(text("SELECT count(*) FROM evidence_records e JOIN pipeline_runs r ON r.id=e.pipeline_run_id WHERE e.stage='deployment' AND r.external_run_id=:run"), {"run": RUN}).scalar_one() == expected
    decisions = connection.execute(text("SELECT p.id,p.decision,p.finalized_at FROM policy_decisions p JOIN pipeline_runs r ON r.id=p.pipeline_run_id WHERE p.policy_id='securesphere-deployment-gate' AND r.external_run_id=:run"), {"run": RUN}).all()
    assert len(decisions) == expected
    assert all(d.finalized_at and d.decision == result["policy_decision"] for d in decisions)
    assert connection.execute(text("SELECT count(*) FROM audit_events WHERE event_type LIKE 'deployment.%' AND details->>'requested_run_id'=:run"), {"run": RUN if case != "unknown_release" else "run-not-present"}).scalar_one() == int(case != "dry_run")
    if decisions:
        links = connection.execute(text("SELECT count(*) FROM policy_decision_evidence WHERE policy_decision_id=:id"), {"id": decisions[0].id}).scalar_one()
        assert links == 7
    assert connection.execute(text("SELECT status FROM pipeline_runs WHERE external_run_id=:run"), {"run": RUN}).scalar_one() == "completed"


def test_failed_audit_rolls_back_admission_authority(database, monkeypatch):
    connection, policy = database
    def fail(*a, **kw): raise RuntimeError("audit unavailable")
    monkeypatch.setattr(service, "create_audit_event", fail)
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        with pytest.raises(service.DeploymentVerificationError):
            service.verify_deployment(session, run_id=RUN, image=IMAGE, namespace=NAMESPACE,
                config=service.DeploymentConfig((NAMESPACE,)), policy=policy)
    assert connection.execute(text("SELECT count(*) FROM evidence_records e JOIN pipeline_runs r ON r.id=e.pipeline_run_id WHERE e.stage='deployment' AND r.external_run_id=:run"), {"run": RUN}).scalar_one() == 0
    assert connection.execute(text("SELECT count(*) FROM policy_decisions p JOIN pipeline_runs r ON r.id=p.pipeline_run_id WHERE p.policy_id='securesphere-deployment-gate' AND r.external_run_id=:run"), {"run": RUN}).scalar_one() == 0

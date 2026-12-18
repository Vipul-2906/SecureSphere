"""Real PostgreSQL/OPA runtime feedback; upstream and Kubernetes identities are controlled."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Event
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.services import runtime_verifier as runtime
from app.services.deployment_verifier import DeploymentConfig, verify_deployment
from app.services.policy_service import PolicyConfig
from deployment_fixtures import make_snapshot, persist_snapshot, RUN, IMAGE, NAMESPACE
from runtime_fixtures import alert_and_pod


@pytest.fixture
def runtime_database():
    url, executable = os.environ.get("SECURESPHERE_TEST_DATABASE_URL"), os.environ.get("SECURESPHERE_TEST_OPA")
    if not url or not executable: pytest.skip("Disposable PostgreSQL and pinned OPA required")
    engine, policy = create_engine(url), PolicyConfig(executable)
    with engine.connect() as connection:
        outer = connection.begin()
        with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
            with session.begin(): persist_snapshot(session, make_snapshot(policy))
            approved = verify_deployment(session, run_id=RUN, image=IMAGE, namespace=NAMESPACE,
                config=DeploymentConfig((NAMESPACE,)), policy=policy, actor="kubernetes-admission",
                request_details={"operation": "CREATE", "name": "runtime-pod", "uid": "request-uuid"})
            assert approved["policy_decision"] == "allow"
        yield connection, policy
        outer.rollback()
    engine.dispose()


@pytest.mark.parametrize("case", ["alert", "replay", "opa_unavailable", "new_run_same_image"])
def test_runtime_event_revokes_image_with_immutable_evidence_and_blocks_admission(runtime_database, case):
    connection, policy = runtime_database
    alert, pod = alert_and_pod()
    config = runtime.RuntimeConfig("test-cluster", (NAMESPACE,))
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        result = runtime.ingest_runtime_alert(session, alert, config=config,
            policy=PolicyConfig("missing-opa") if case == "opa_unavailable" else policy, pod_reader=lambda *a: pod)
        assert result["release_trust"] == "untrusted" and not result["duplicate"]
        if case == "replay":
            replay = runtime.ingest_runtime_alert(session, alert, config=config, policy=policy, pod_reader=lambda *a: pod)
            assert replay["duplicate"] and replay["evidence_id"] == result["evidence_id"]
        run_id = RUN
        if case == "new_run_same_image":
            run_id = "run-second-runtime-fixture"
            with session.begin(): persist_snapshot(session, make_snapshot(policy, run_id=run_id))
        denied = verify_deployment(session, run_id=run_id, image=IMAGE, namespace=NAMESPACE, config=DeploymentConfig((NAMESPACE,)), policy=policy)
        assert denied["policy_decision"] == "deny" and "runtime_image_untrusted" in denied["policy_evaluation"]["reasons"]
    row = connection.execute(text("SELECT id,payload,content_sha256 FROM evidence_records WHERE evidence_id=:id"), {"id": result["evidence_id"]}).one()
    assert runtime._sha(row.payload) == row.content_sha256
    assert "sensitive command" not in json.dumps(row.payload)
    assert row.payload["details"]["commit_hash"] == "a" * 40 and row.payload["details"]["pod_uid"] == pod["metadata"]["uid"]
    decisions = connection.execute(text("SELECT id,decision,finalized_at FROM policy_decisions WHERE id=:id"), {"id": result["policy_decision_id"]}).all()
    assert len(decisions) == 1 and decisions[0].decision == "deny" and decisions[0].finalized_at
    assert connection.execute(text("SELECT count(*) FROM policy_decision_evidence WHERE policy_decision_id=:id"), {"id": decisions[0].id}).scalar_one() == 4
    assert connection.execute(text("SELECT status FROM pipeline_runs WHERE external_run_id=:id"), {"id": RUN}).scalar_one() == "completed"


def test_failed_audit_cannot_acknowledge_partial_revocation(runtime_database, monkeypatch):
    connection, policy = runtime_database
    alert, pod = alert_and_pod()
    def unavailable(*a, **kw): raise RuntimeError("audit unavailable")
    monkeypatch.setattr(runtime, "create_audit_event", unavailable)
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        with pytest.raises(runtime.RuntimeVerificationError):
            runtime.ingest_runtime_alert(session, alert, config=runtime.RuntimeConfig("test-cluster", (NAMESPACE,)), policy=policy, pod_reader=lambda *a: pod)
        assert not runtime.image_is_revoked(session, IMAGE.split("@")[1])
    assert connection.execute(text("SELECT count(*) FROM evidence_records e JOIN pipeline_runs r ON r.id=e.pipeline_run_id WHERE e.stage='runtime' AND r.external_run_id=:run"), {"run": RUN}).scalar_one() == 0


def test_unapproved_workload_cannot_revoke_a_claimed_release(runtime_database):
    connection, policy = runtime_database
    alert, pod = alert_and_pod()
    alert["output_fields"]["k8s.pod.name"] = pod["metadata"]["name"] = "other-unadmitted-pod"
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        with pytest.raises(runtime.RuntimeAlertRejected):
            runtime.ingest_runtime_alert(session, alert, config=runtime.RuntimeConfig("test-cluster", (NAMESPACE,)), policy=policy, pod_reader=lambda *a: pod)
        assert not runtime.image_is_revoked(session, IMAGE.split("@")[1])


def test_admission_waits_for_inflight_runtime_revocation(monkeypatch):
    url, executable = os.environ.get("SECURESPHERE_TEST_DATABASE_URL"), os.environ.get("SECURESPHERE_TEST_OPA")
    if not url or not executable: pytest.skip("Disposable PostgreSQL and OPA required")
    engine, policy = create_engine(url), PolicyConfig(executable)
    run_id, digest = "run-" + uuid4().hex[:12], "sha256:" + uuid4().hex * 2
    image = "registry.test/runtime-race@" + digest
    with Session(engine) as session:
        with session.begin(): persist_snapshot(session, make_snapshot(policy, run_id=run_id, digest=digest))
        verify_deployment(session, run_id=run_id, image=image, namespace=NAMESPACE, config=DeploymentConfig((NAMESPACE,)), policy=policy,
            request_details={"operation":"CREATE", "name":"runtime-pod"})
    alert, pod = alert_and_pod(run_id, image)
    writer_ready, release_writer, admission_started = Event(), Event(), Event()
    original_audit = runtime.create_audit_event
    def hold_transaction(*args, **kwargs):
        original_audit(*args, **kwargs)
        writer_ready.set()
        assert release_writer.wait(15)
    monkeypatch.setattr(runtime, "create_audit_event", hold_transaction)
    def write():
        with Session(engine) as session:
            return runtime.ingest_runtime_alert(session, alert, config=runtime.RuntimeConfig("race-cluster", (NAMESPACE,)), policy=policy, pod_reader=lambda *a: pod)
    def admit():
        admission_started.set()
        with Session(engine) as session:
            return verify_deployment(session, run_id=run_id, image=image, namespace=NAMESPACE, config=DeploymentConfig((NAMESPACE,)), policy=policy)
    with ThreadPoolExecutor(max_workers=2) as pool:
        writer = pool.submit(write)
        assert writer_ready.wait(15)
        admission = pool.submit(admit)
        assert admission_started.wait(5)
        try:
            with pytest.raises(TimeoutError): admission.result(timeout=0.3)
        finally:
            release_writer.set()
        assert writer.result(timeout=15)["release_trust"] == "untrusted"
        assert "runtime_image_untrusted" in admission.result(timeout=15)["policy_evaluation"]["reasons"]
    engine.dispose()

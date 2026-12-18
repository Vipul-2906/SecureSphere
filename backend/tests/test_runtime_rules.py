"""Rule-pack contracts and controlled alert feedback, not live sensor coverage.

Falco compilation is captured separately under docs/evaluation/raw/phase2/falco.
The DB cases use real PostgreSQL/OPA with a deliberately controlled Pod reader.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session
import yaml

from app.services import runtime_verifier as runtime
from app.services.deployment_verifier import DeploymentConfig, verify_deployment
from deployment_fixtures import IMAGE, NAMESPACE, RUN
from runtime_fixtures import alert_and_pod
from test_runtime_database import runtime_database


ADDITIONAL_RULES = (
    ("SecureSphere Sensitive File Write Attempt", "Critical"),
    ("SecureSphere Service Account Token Read Attempt", "Warning"),
    ("SecureSphere Unexpected TCP Connection", "Warning"),
    ("SecureSphere Root UID Switch Attempt", "Critical"),
)
RULE_PATH = Path(__file__).resolve().parents[1] / "app/policies/runtime_rules.yaml"
IDENTITY_FIELDS = {"container.id", "container.image.digest", "k8s.ns.name", "k8s.pod.name", "k8s.pod.uid"}


def test_rule_pack_registry_namespace_and_minimal_identity_contract():
    pack = yaml.safe_load(RULE_PATH.read_text(encoding="utf-8"))
    # Manifest preparation replaces this first entry with exact operator namespaces.
    assert pack[0] == {"list": "securesphere_monitored_namespaces", "items": [NAMESPACE]}
    rules = {item["rule"]: item for item in pack if "rule" in item}
    assert len(rules) == len([item for item in pack if "rule" in item])
    assert {name: rule["priority"].title() for name, rule in rules.items()} == runtime.RULES
    assert dict(ADDITIONAL_RULES).items() <= runtime.RULES.items()
    for rule in rules.values():
        assert rule["source"] == "syscall"
        assert "and container.id != host" in rule["condition"]
        assert "and k8s.ns.name in (securesphere_monitored_namespaces)" in rule["condition"]
        # No command, file content, destination address or credential enters the alert.
        assert set(re.findall(r"%([\w.]+)", rule["output"])) == IDENTITY_FIELDS


@pytest.mark.parametrize("name,priority", ADDITIONAL_RULES)
@pytest.mark.parametrize("case", ["valid", "wrong_priority", "wrong_source", "namespace", "stale", "missing_digest", "missing_uid"])
def test_additional_rules_require_same_complete_fresh_sensor_identity(name, priority, case):
    alert, pod = alert_and_pod()
    alert.update(rule=name, priority=priority)
    if case == "wrong_priority":
        alert["priority"] = "Warning" if priority == "Critical" else "Critical"
    elif case == "wrong_source":
        alert["source"] = "k8saudit"
    elif case == "namespace":
        alert["output_fields"]["k8s.ns.name"] = "default"
    elif case == "stale":
        alert["time"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    elif case == "missing_digest":
        alert["output_fields"].pop("container.image.digest")
    elif case == "missing_uid":
        alert["output_fields"].pop("k8s.pod.uid")
    config = runtime.RuntimeConfig("test-cluster", (NAMESPACE,))
    if case != "valid":
        with pytest.raises(runtime.RuntimeAlertRejected):
            runtime.parse_alert(alert, config, datetime.now(timezone.utc))
        return
    identity = runtime.parse_alert(alert, config, datetime.now(timezone.utc))
    workload = runtime.correlate_pod(identity, pod)
    assert workload["rule"] == name and workload["priority"] == priority
    assert workload["image_digest"] == IMAGE.split("@")[1] and workload["run_id"] == RUN


@pytest.mark.parametrize("name,priority", ADDITIONAL_RULES)
def test_each_additional_rule_revokes_only_correlated_authorized_release(runtime_database, name, priority):
    connection, policy = runtime_database
    alert, pod = alert_and_pod()
    alert.update(rule=name, priority=priority)
    config = runtime.RuntimeConfig("test-cluster", (NAMESPACE,))
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        result = runtime.ingest_runtime_alert(session, alert, config=config, policy=policy, pod_reader=lambda *args: pod)
        assert result["accepted"] and result["release_trust"] == "untrusted"
        denied = verify_deployment(session, run_id=RUN, image=IMAGE, namespace=NAMESPACE,
            config=DeploymentConfig((NAMESPACE,)), policy=policy)
        assert denied["policy_decision"] == "deny"
        assert "runtime_image_untrusted" in denied["policy_evaluation"]["reasons"]
    record = connection.execute(text("SELECT payload,content_sha256 FROM evidence_records WHERE evidence_id=:id"),
        {"id": result["evidence_id"]}).one()
    assert runtime._sha(record.payload) == record.content_sha256
    assert record.payload["details"]["rule"] == name
    assert record.payload["details"]["priority"] == priority
    assert record.payload["details"]["rules_sha256"] == hashlib.sha256(RULE_PATH.read_bytes()).hexdigest()
    assert "sensitive command" not in json.dumps(record.payload)


@pytest.mark.parametrize("name,priority", ADDITIONAL_RULES)
def test_additional_rule_cannot_revoke_a_different_live_pod(runtime_database, name, priority):
    connection, policy = runtime_database
    alert, pod = alert_and_pod()
    alert.update(rule=name, priority=priority)
    pod["metadata"]["uid"] = "different-pod-uid"
    with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
        with pytest.raises(runtime.RuntimeAlertRejected):
            runtime.ingest_runtime_alert(session, alert, config=runtime.RuntimeConfig("test-cluster", (NAMESPACE,)),
                policy=policy, pod_reader=lambda *args: pod)
        assert not runtime.image_is_revoked(session, IMAGE.split("@")[1])

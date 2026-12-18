from datetime import datetime, timedelta, timezone
import json

import pytest

from app.services import runtime_verifier as runtime
from deployment_fixtures import NAMESPACE
from runtime_fixtures import alert_and_pod


@pytest.mark.parametrize("case", ["valid", "critical", "unknown_rule", "wrong_priority", "wrong_source", "missing_uid", "missing_digest",
    "missing_container", "bad_container", "unmonitored_namespace", "stale", "future", "naive_time", "wrong_node"])
def test_alert_requires_complete_fresh_known_sensor_identity(case):
    alert, _ = alert_and_pod()
    if case == "critical": alert.update(rule="SecureSphere Executable Write", priority="Critical")
    elif case == "unknown_rule": alert["rule"] = "Client supplied approval"
    elif case == "wrong_priority": alert["priority"] = "Informational"
    elif case == "wrong_source": alert["source"] = "k8saudit"
    elif case == "missing_uid": alert["output_fields"].pop("k8s.pod.uid")
    elif case == "missing_digest": alert["output_fields"].pop("container.image.digest")
    elif case == "missing_container": alert["output_fields"].pop("container.id")
    elif case == "bad_container": alert["output_fields"]["container.id"] = "short"
    elif case == "unmonitored_namespace": alert["output_fields"]["k8s.ns.name"] = "other"
    elif case == "stale": alert["time"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    elif case == "future": alert["time"] = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    elif case == "naive_time": alert["time"] = datetime.now().isoformat()
    elif case == "wrong_node": alert["hostname"] = "--node"
    config = runtime.RuntimeConfig("test-cluster", (NAMESPACE,))
    if case in {"valid", "critical"}:
        assert runtime.parse_alert(alert, config, datetime.now(timezone.utc))["rule"] == alert["rule"]
    else:
        with pytest.raises(runtime.RuntimeAlertRejected): runtime.parse_alert(alert, config, datetime.now(timezone.utc))


@pytest.mark.parametrize("case", ["valid", "uid", "node", "namespace", "run", "container", "observed_digest", "declared_digest", "ambiguous"])
def test_workload_correlation_uses_kubernetes_identity_not_alert_claims(case):
    alert, pod = alert_and_pod()
    identity = runtime.parse_alert(alert, runtime.RuntimeConfig("test-cluster", (NAMESPACE,)), datetime.now(timezone.utc))
    if case == "uid": pod["metadata"]["uid"] = "other-uid"
    elif case == "node": pod["spec"]["nodeName"] = "other-node"
    elif case == "namespace": pod["metadata"]["namespace"] = "other"
    elif case == "run": pod["metadata"]["annotations"] = {}
    elif case == "container": pod["status"]["containerStatuses"][0]["containerID"] = "containerd://" + "e" * 64
    elif case == "observed_digest": pod["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "b" * 64
    elif case == "declared_digest": pod["spec"]["containers"][0]["image"] = "registry.test/app:latest"
    elif case == "ambiguous": pod["status"]["containerStatuses"] *= 2
    if case == "valid":
        result = runtime.correlate_pod(identity, pod)
        assert len(result["container_id"]) == 64 and result["run_id"]
    else:
        with pytest.raises(runtime.RuntimeAlertRejected): runtime.correlate_pod(identity, pod)


@pytest.mark.parametrize("url", ["http://kubernetes", "https://name/api", "https://user:password@name", "https://name?key=x"])
def test_kubernetes_endpoint_never_allows_plaintext_or_embedded_credentials(url):
    with pytest.raises(runtime.RuntimeVerificationError): runtime.RuntimeConfig("test-cluster", (NAMESPACE,), kubernetes_url=url)


def test_kubernetes_lookup_is_bounded_authenticated_and_does_not_follow_redirects(tmp_path, monkeypatch):
    token = tmp_path / "token"; token.write_text("rotating-test-token")
    config = runtime.RuntimeConfig("test-cluster", (NAMESPACE,), token_file=token, ca_file=tmp_path / "ca")
    calls = []
    class Connection:
        def __init__(self, host, port, **kw):
            assert host == "kubernetes.default.svc" and kw["timeout"] == 5
        def request(self, method, path, headers):
            calls.append(headers["Authorization"])
            assert method == "GET" and path == f"/api/v1/namespaces/{NAMESPACE}/pods/runtime-pod"
        def getresponse(self): return self
        status = 200
        def read(self, maximum):
            assert maximum == 512 * 1024 + 1
            return b'{"kind":"Pod"}'
        def close(self): pass
    monkeypatch.setattr(runtime.ssl, "create_default_context", lambda **kw: object())
    monkeypatch.setattr(runtime.http.client, "HTTPSConnection", Connection)
    assert runtime.read_pod(NAMESPACE, "runtime-pod", config)["kind"] == "Pod"
    token.write_text("new-test-token")
    runtime.read_pod(NAMESPACE, "runtime-pod", config)
    assert calls == ["Bearer rotating-test-token", "Bearer new-test-token"]
    Connection.status = 302
    with pytest.raises(runtime.RuntimeVerificationError): runtime.read_pod(NAMESPACE, "runtime-pod", config)

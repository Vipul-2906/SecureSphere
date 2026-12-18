from datetime import datetime, timezone
from app.services.runtime_verifier import RULES
from deployment_fixtures import RUN, IMAGE, NAMESPACE


def alert_and_pod(run_id=RUN, image=IMAGE):
    cid = "d" * 64
    alert = {"time": datetime.now(timezone.utc).isoformat(), "rule": "SecureSphere Shell Execution",
        "priority": "Warning", "source": "syscall", "hostname": "test-node", "output": "sensitive command is deliberately not persisted",
        "output_fields": {"k8s.ns.name": NAMESPACE, "k8s.pod.name": "runtime-pod", "k8s.pod.uid": "11111111-2222-3333-4444-555555555555",
            "container.id": cid[:12], "container.image.digest": image.split("@")[1]}}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "runtime-pod", "namespace": NAMESPACE,
        "uid": alert["output_fields"]["k8s.pod.uid"], "annotations": {"securesphere.io/run-id": run_id}},
        "spec": {"nodeName": "test-node", "containers": [{"name": "app", "image": image}]},
        "status": {"containerStatuses": [{"name": "app", "containerID": "containerd://" + cid, "imageID": image}]}}
    return alert, pod

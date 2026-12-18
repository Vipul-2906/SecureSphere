"""Prepare runtime collector/Falco manifests for an operator-controlled cluster.

Creates private files only. The Falco DaemonSet has kernel capabilities and a
read-only host runtime-socket mount; apply only on nodes intended for monitoring.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import shutil
import subprocess

import yaml
from prepare_kind import write_json

FALCO_IMAGE = "falcosecurity/falco@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"


def prepare(root, image, database_file, cluster_id, namespaces):
    project = Path(__file__).resolve().parents[1]
    if (not root.is_absolute() or not database_file.is_absolute() or root.resolve().is_relative_to(project)
            or root.exists() or not re.fullmatch(r"[a-zA-Z0-9._:-]{3,100}", cluster_id)
            or not namespaces or len(set(namespaces)) != len(namespaces)
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", n) for n in namespaces)
            or not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", image)):
        raise ValueError("Use new private absolute paths, pinned image, cluster ID and exact namespace names.")
    database_url = database_file.read_text().strip()
    if not database_url.startswith("postgresql+psycopg://"):
        raise ValueError("A PostgreSQL application-role URL is required")
    executable = shutil.which("openssl")
    if not executable:
        raise RuntimeError("OpenSSL is required")
    root.mkdir(parents=True, mode=0o700)
    def openssl(*args):
        subprocess.run([executable, *args], cwd=root, check=True, capture_output=True, timeout=30)
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "30",
            "-subj", "/CN=SecureSphere runtime lab CA", "-addext", "basicConstraints=critical,CA:TRUE")
    for name, purpose, cn in [("collector", "serverAuth", "securesphere-runtime.securesphere-system.svc"), ("sensor", "clientAuth", "securesphere-falco-sensors")]:
        openssl("req", "-newkey", "rsa:3072", "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + cn)
        extension = "basicConstraints=CA:FALSE\nextendedKeyUsage=" + purpose + "\n"
        if name == "collector": extension += "subjectAltName=DNS:" + cn + "\n"
        (root / (name + ".ext")).write_text(extension)
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", name + ".crt", "-days", "30", "-extfile", name + ".ext")
    for name in ("ca.key", "collector.key", "sensor.key"): (root / name).chmod(0o600)
    rules = yaml.safe_load((project / "backend/app/policies/runtime_rules.yaml").read_text())
    rules[0]["items"] = list(namespaces)
    rule_bytes = yaml.safe_dump(rules, sort_keys=False).encode()
    (root / "runtime_rules.yaml").write_bytes(rule_bytes)
    configuration = {"config_files": [], "watch_config_files": False, "rules_files": ["/etc/securesphere/runtime_rules.yaml"],
        "engine": {"kind": "modern_ebpf"}, "json_output": True, "json_include_output_fields_property": True,
        "stdout_output": {"enabled": True}, "syslog_output": {"enabled": False}, "log_syslog": False, "log_stderr": True,
        "priority": "warning", "buffered_outputs": False, "load_plugins": ["container"],
        "plugins": [{"name": "container", "library_path": "/usr/share/falco/plugins/libcontainer.so", "init_config": {
            "hooks": ["create", "start"], "engines": {"containerd": {"enabled": False},
                "cri": {"enabled": True, "sockets": ["/run/containerd/containerd.sock"]}, "docker": {"enabled": False}, "podman": {"enabled": False},
                "lxc": {"enabled": False}, "libvirt_lxc": {"enabled": False}, "bpm": {"enabled": False}}}}],
        "http_output": {"enabled": True, "url": "https://securesphere-runtime.securesphere-system.svc/events", "mtls": True,
            "insecure": False, "ca_cert": "/sensor-tls/ca.crt", "client_cert": "/sensor-tls/tls.crt", "client_key": "/sensor-tls/tls.key"},
        "webserver": {"enabled": True, "listen_port": 8765, "k8s_healthz_endpoint": "/healthz"}}
    config_bytes = yaml.safe_dump(configuration, sort_keys=False).encode()
    (root / "falco.yaml").write_bytes(config_bytes)
    namespace = "securesphere-system"
    resources = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "securesphere-runtime", "namespace": namespace}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "securesphere-runtime-rules", "namespace": namespace},
            "data": {"runtime_rules.yaml": rule_bytes.decode(), "falco.yaml": config_bytes.decode()}},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "runtime-db", "namespace": namespace},
            "stringData": {"SECURESPHERE_DATABASE_URL": database_url}}]
    encode = lambda data: base64.b64encode(data).decode()
    for name in ("collector", "sensor"):
        resources.append({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "runtime-" + name + "-tls", "namespace": namespace},
            "type": "Opaque", "data": {"ca.crt": encode((root / "ca.crt").read_bytes()),
                "tls.crt": encode((root / (name + ".crt")).read_bytes()), "tls.key": encode((root / (name + ".key")).read_bytes())}})
    for target in namespaces:
        resources += [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "securesphere-runtime-pod-reader", "namespace": target},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "securesphere-runtime-pod-reader", "namespace": target},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "securesphere-runtime-pod-reader"},
            "subjects": [{"kind": "ServiceAccount", "name": "securesphere-runtime", "namespace": namespace}]}]
    resources += [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "securesphere-runtime", "namespace": namespace}, "spec": {
        "replicas": 1, "selector": {"matchLabels": {"app": "securesphere-runtime"}}, "template": {"metadata": {"labels": {"app": "securesphere-runtime"}}, "spec": {
            "serviceAccountName": "securesphere-runtime", "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "collector", "image": image, "command": ["python", "-m", "app.runtime_server"],
                "envFrom": [{"secretRef": {"name": "runtime-db"}}], "env": [
                    {"name": "SECURESPHERE_RUNTIME_ENABLED", "value": "true"}, {"name": "SECURESPHERE_POLICY_ENABLED", "value": "true"},
                    {"name": "SECURESPHERE_CLUSTER_ID", "value": cluster_id}, {"name": "SECURESPHERE_RUNTIME_NAMESPACES", "value": ",".join(namespaces)},
                    {"name": "SECURESPHERE_RUNTIME_RULES", "value": "/etc/securesphere/runtime_rules.yaml"}],
                "securityContext": {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}},
                "readinessProbe": {"tcpSocket": {"port": 8444}},
                "volumeMounts": [{"name": "tls", "mountPath": "/tls", "readOnly": True}, {"name": "rules", "mountPath": "/etc/securesphere", "readOnly": True}, {"name": "tmp", "mountPath": "/tmp"}]}],
            "volumes": [{"name": "tls", "secret": {"secretName": "runtime-collector-tls", "defaultMode": 0o440}}, {"name": "rules", "configMap": {"name": "securesphere-runtime-rules"}},
                        {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}]}}}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "securesphere-runtime", "namespace": namespace},
            "spec": {"selector": {"app": "securesphere-runtime"}, "ports": [{"port": 443, "targetPort": 8444}]}}]
    write_json(root, "runtime-collector.json", {"apiVersion": "v1", "kind": "List", "items": resources})
    daemon = {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": "securesphere-falco", "namespace": namespace}, "spec": {
        "selector": {"matchLabels": {"app": "securesphere-falco"}}, "template": {"metadata": {"labels": {"app": "securesphere-falco"}}, "spec": {
            "hostPID": True, "automountServiceAccountToken": False, "tolerations": [{"operator": "Exists"}],
            "containers": [{"name": "falco", "image": FALCO_IMAGE, "command": ["/usr/bin/falco", "-c", "/etc/securesphere/falco.yaml"],
                "env": [{"name": "FALCO_HOSTNAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}}],
                "securityContext": {"runAsUser": 0, "privileged": False, "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"], "add": ["BPF", "PERFMON", "SYS_RESOURCE", "SYS_PTRACE"]},
                    "seccompProfile": {"type": "Unconfined"}, "appArmorProfile": {"type": "Unconfined"}},
                "resources": {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "2", "memory": "1Gi"}},
                "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8765}, "initialDelaySeconds": 10},
                "volumeMounts": [{"name": "rules", "mountPath": "/etc/securesphere", "readOnly": True}, {"name": "tls", "mountPath": "/sensor-tls", "readOnly": True},
                    {"name": "proc", "mountPath": "/host/proc", "readOnly": True}, {"name": "runtime", "mountPath": "/host/run/containerd/containerd.sock", "readOnly": True},
                    {"name": "tracing", "mountPath": "/sys/kernel/tracing", "readOnly": True}, {"name": "tmp", "mountPath": "/tmp"}]}],
            "volumes": [{"name": "rules", "configMap": {"name": "securesphere-runtime-rules"}}, {"name": "tls", "secret": {"secretName": "runtime-sensor-tls", "defaultMode": 0o400}},
                {"name": "proc", "hostPath": {"path": "/proc", "type": "Directory"}}, {"name": "runtime", "hostPath": {"path": "/run/containerd/containerd.sock", "type": "Socket"}},
                {"name": "tracing", "hostPath": {"path": "/sys/kernel/tracing", "type": "Directory"}}, {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "128Mi"}}]}}}}
    write_json(root, "runtime-falco.json", daemon)
    print("Prepared private runtime manifests. No cluster was changed. Rule pack SHA256 " + hashlib.sha256(rule_bytes).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, required=True)
    parser.add_argument("--database-url-file", type=Path, required=True)
    parser.add_argument("--collector-image", required=True)
    parser.add_argument("--cluster-id", required=True)
    parser.add_argument("--namespaces", default="securesphere-workloads")
    args = parser.parse_args()
    prepare(args.state_directory, args.collector_image, args.database_url_file, args.cluster_id, tuple(args.namespaces.split(",")))

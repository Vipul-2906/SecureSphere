"""Prepare a NEW local Kind cluster's admission files; no cluster is changed here.

Secrets are written only into a new, operator-supplied directory outside the
project. Keep that directory private. Requires Python 3.12 and OpenSSL on PATH.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess


def write_json(root, name, value):
    path = root / name
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    path.chmod(0o600)


def prepare(root, image, node_image, database_file, cluster_name="securesphere-stage7"):
    project = Path(__file__).resolve().parents[1]
    root = root.resolve()
    database_file = database_file.resolve()
    if root.is_relative_to(project) or root.exists() or not database_file.is_absolute():
        raise ValueError("Use a NEW state directory outside the checkout and an absolute database URL file.")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", image)
            or not re.fullmatch(r"kindest/node:v[0-9.]+@sha256:[a-f0-9]{64}", node_image)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", cluster_name)):
        raise ValueError("Pinned webhook/node digests and a safe cluster name are required.")
    database_url = database_file.read_text(encoding="utf-8").strip()
    if not database_url.startswith("postgresql+psycopg://"):
        raise ValueError("A PostgreSQL application-role URL is required.")
    executable = shutil.which("openssl")
    if not executable:
        raise RuntimeError("OpenSSL is required")
    root.mkdir(parents=True, mode=0o700)
    def openssl(*args):
        result = subprocess.run([executable, *args], cwd=root, capture_output=True, timeout=30, check=False)
        if result.returncode:
            raise RuntimeError("Certificate generation failed")
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "30",
            "-subj", "/CN=SecureSphere local admission CA", "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:3072", "-nodes", "-keyout", "tls.key", "-out", "tls.csr", "-subj", "/CN=securesphere-admission.securesphere-system.svc")
    (root / "server.ext").write_text("subjectAltName=DNS:securesphere-admission.securesphere-system.svc\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tls.crt", "-days", "30", "-extfile", "server.ext")
    for name in ("ca.key", "tls.key"):
        (root / name).chmod(0o600)
    token = secrets.token_urlsafe(48)
    write_json(root, "webhook-auth.json", {"apiVersion": "v1", "kind": "Config", "users": [
        {"name": "securesphere-admission.securesphere-system.svc", "user": {"token": token}}]})
    write_json(root, "admission-config.json", {"apiVersion": "apiserver.config.k8s.io/v1", "kind": "AdmissionConfiguration", "plugins": [
        {"name": "ValidatingAdmissionWebhook", "configuration": {"apiVersion": "apiserver.config.k8s.io/v1", "kind": "WebhookAdmissionConfiguration",
            "kubeConfigFile": "/etc/securesphere-admission/webhook-auth.json"}}]})
    mount = str(root).replace("\\", "/")
    write_json(root, "kind-config.json", {"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4", "name": cluster_name,
        "containerdConfigPatches": ['[plugins."io.containerd.grpc.v1.cri".registry]\n  config_path = "/etc/containerd/certs.d"\n'],
        "nodes": [{"role": "control-plane", "image": node_image,
            "extraMounts": [{"hostPath": mount, "containerPath": "/etc/securesphere-admission", "readOnly": True}],
            "kubeadmConfigPatches": ["kind: ClusterConfiguration\napiServer:\n  extraArgs:\n    admission-control-config-file: /etc/securesphere-admission/admission-config.json\n  extraVolumes:\n  - name: securesphere-admission\n    hostPath: /etc/securesphere-admission\n    mountPath: /etc/securesphere-admission\n    readOnly: true\n    pathType: Directory\n"]}]})
    namespace = "securesphere-system"
    encode = lambda data: base64.b64encode(data).decode("ascii")
    resources = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "securesphere-workloads", "labels": {
            "securesphere.io/enforce": "true", "pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "v1.34"}}},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "admission-tls", "namespace": namespace}, "type": "kubernetes.io/tls",
            "data": {"tls.crt": encode((root / "tls.crt").read_bytes()), "tls.key": encode((root / "tls.key").read_bytes())}},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "admission-config", "namespace": namespace},
            "stringData": {"SECURESPHERE_DATABASE_URL": database_url, "SECURESPHERE_ADMISSION_TOKEN": token}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "securesphere-admission", "namespace": namespace},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "securesphere-admission"}}, "template": {
                "metadata": {"labels": {"app": "securesphere-admission"}}, "spec": {"automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "webhook", "image": image, "imagePullPolicy": "IfNotPresent",
                        "command": ["python", "-m", "uvicorn", "app.admission:app", "--host", "0.0.0.0", "--port", "8443",
                                    "--ssl-keyfile", "/tls/tls.key", "--ssl-certfile", "/tls/tls.crt", "--no-access-log"],
                        "ports": [{"containerPort": 8443}], "envFrom": [{"secretRef": {"name": "admission-config"}}],
                        "env": [{"name": "SECURESPHERE_DEPLOYMENT_ENABLED", "value": "true"}, {"name": "SECURESPHERE_POLICY_ENABLED", "value": "true"},
                                {"name": "SECURESPHERE_DEPLOYMENT_NAMESPACES", "value": "securesphere-workloads"},
                                {"name": "SECURESPHERE_CONTAINER_MIN_SEVERITY", "value": "HIGH"}],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}},
                        "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8443, "scheme": "HTTPS"}},
                        "volumeMounts": [{"name": "tls", "mountPath": "/tls", "readOnly": True}, {"name": "tmp", "mountPath": "/tmp"}]}],
                    "volumes": [{"name": "tls", "secret": {"secretName": "admission-tls", "defaultMode": 0o440}}, {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}]}}}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "securesphere-admission", "namespace": namespace},
            "spec": {"selector": {"app": "securesphere-admission"}, "ports": [{"port": 443, "targetPort": 8443}]}}
    ]
    write_json(root, "bootstrap.json", {"apiVersion": "v1", "kind": "List", "items": resources})
    write_json(root, "webhook.json", {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
        "metadata": {"name": "securesphere-image-admission"}, "webhooks": [{"name": "images.securesphere.io", "admissionReviewVersions": ["v1"],
            "sideEffects": "NoneOnDryRun", "failurePolicy": "Fail", "matchPolicy": "Equivalent", "timeoutSeconds": 10,
            "namespaceSelector": {"matchLabels": {"securesphere.io/enforce": "true"}},
            "rules": [{"operations": ["CREATE", "UPDATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods", "pods/ephemeralcontainers"], "scope": "Namespaced"}],
            "clientConfig": {"service": {"name": "securesphere-admission", "namespace": namespace, "path": "/validate", "port": 443},
                             "caBundle": encode((root / "ca.crt").read_bytes())}}]})
    print("Prepared local cluster files. No cluster has been created. Keep the state directory private.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, required=True)
    parser.add_argument("--database-url-file", type=Path, required=True)
    parser.add_argument("--webhook-image", required=True)
    parser.add_argument("--node-image", required=True)
    parser.add_argument("--cluster-name", default="securesphere-stage7")
    args = parser.parse_args()
    if not args.state_directory.is_absolute() or not args.database_url_file.is_absolute():
        parser.error("State directory and database URL file must be absolute paths.")
    prepare(args.state_directory, args.webhook_image, args.node_image, args.database_url_file, args.cluster_name)

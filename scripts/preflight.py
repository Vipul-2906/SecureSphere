#!/usr/bin/env python3
"""Read-only host checks for the SecureSphere full local demo."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "securesphere-integration"
CLUSTER = "securesphere-integration"
NODE = CLUSTER + "-control-plane"
REGISTRY = CLUSTER + "-registry"
PORTS = (18000, 19090, 13000, 15010)
PINNED_TOOLS = {
    "GITLEAKS_VERSION": "8.30.1",
    "OSV_SCANNER_VERSION": "2.7.1",
    "SYFT_VERSION": "1.57.1",
    "COSIGN_VERSION": "3.1.6",
    "TRIVY_VERSION": "0.77.0",
    "OPA_VERSION": "1.23.0",
}


def run(args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, check=False)


def docker_json(args: list[str]):
    result = run(["docker", *args])
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Docker command failed")
    return json.loads(result.stdout)


def integration_containers(service: str) -> list[dict]:
    ids = run(["docker", "ps", "--all", "--no-trunc", "--filter",
               f"label=com.docker.compose.project={PROJECT}", "--filter",
               f"label=com.docker.compose.service={service}", "--filter",
               "label=com.docker.compose.oneoff=False", "--format", "{{.ID}}"])
    if ids.returncode:
        raise RuntimeError(ids.stderr.strip() or "Docker container listing failed")
    found = []
    for identifier in filter(None, ids.stdout.splitlines()):
        values = docker_json(["inspect", identifier])
        if len(values) != 1:
            raise RuntimeError("Container identity is ambiguous")
        item = values[0]
        labels = item.get("Config", {}).get("Labels") or {}
        if (item.get("Id") != identifier
                or labels.get("com.docker.compose.project") != PROJECT
                or labels.get("com.docker.compose.service") != service
                or labels.get("com.docker.compose.oneoff", "False").lower() != "false"):
            raise RuntimeError("Compose ownership labels did not match")
        found.append(item)
    return found


def port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def internet(url: str) -> bool:
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "SecureSphere-preflight/1"})
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            return 200 <= response.status < 500
    except urllib.error.HTTPError as exc:
        return exc.code < 500
    except (OSError, TimeoutError):
        return False


def check(name: str, ok: bool, detail: str, fix: str = "") -> bool:
    print(f"{'PASS' if ok else 'FAIL'} | {name} | {detail}")
    if not ok and fix:
        print(f"       Fix: {fix}")
    return ok


def main() -> int:
    results = []
    results.append(check("Python 3.12+", sys.version_info >= (3, 12), sys.version.split()[0],
                         "Install Python 3.12 or later and rerun with that interpreter."))

    docker = shutil.which("docker")
    if not docker:
        results.append(check("Docker Linux daemon", False, "docker CLI not found",
                             "Install Docker Desktop, switch to Linux containers, and start it."))
    else:
        info = run([docker, "info", "--format", "{{.OSType}} {{.ServerVersion}}"])
        linux = info.returncode == 0 and info.stdout.strip().startswith("linux ")
        results.append(check("Docker Linux daemon", linux,
                             info.stdout.strip() if linux else info.stderr.strip() or info.stdout.strip(),
                             "Start Docker Desktop in Linux container mode; this check does not start or stop containers."))

    for label, url in (("GitHub reachability", "https://github.com/"),
                       ("OSV reachability", "https://api.osv.dev/")):
        ok = internet(url)
        results.append(check(label, ok, "HTTPS endpoint reachable" if ok else "HTTPS request failed",
                             "Restore outbound HTTPS/DNS access; the live dependency scan needs this endpoint."))

    dockerfile = ROOT / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8") if dockerfile.is_file() else ""
    pins_ok = all(re.search(rf"^ARG {re.escape(key)}={re.escape(value)}$", text, re.M)
                  for key, value in PINNED_TOOLS.items())
    pin_text = ", ".join(f"{name.removesuffix('_VERSION').lower()} {version}"
                         for name, version in PINNED_TOOLS.items())
    results.append(check("Pinned tool versions", pins_ok,
                         pin_text if pins_ok else "Dockerfile pins do not match the documented versions",
                         "Restore the reviewed version pins in Dockerfile; do not upgrade tools during the demo."))

    env_file = ROOT / ".env"
    env_text = env_file.read_text(encoding="utf-8", errors="ignore") if env_file.is_file() else ""
    required = ("SECURESPHERE_SOURCE_PATH", "SECURESPHERE_API_KEY", "SECURESPHERE_DB_ADMIN_PASSWORD",
                "SECURESPHERE_DB_APP_PASSWORD")
    env_ok = env_file.is_file() and all(re.search(rf"^{key}=.+$", env_text, re.M) for key in required)
    results.append(check("Private .env", env_ok,
                         "required keys present; values withheld" if env_ok else "missing file or required keys",
                         "Run `python start.py --full` once to create it, then set the private source path and strong credentials."))
    values = {}
    for line in env_text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    source_value = os.environ.get("SECURESPHERE_SOURCE_PATH", values.get("SECURESPHERE_SOURCE_PATH", ""))
    source_path = Path(source_value).expanduser() if source_value else None
    source_ok = bool(source_path and source_path.is_dir() and (source_path / ".git").exists())
    results.append(check("Configured Git source", source_ok,
                         "configured source repository is readable" if source_ok else "source directory or .git metadata missing",
                         "Run `python scripts/prepare_demo_repo.py`, set SECURESPHERE_SOURCE_PATH to that directory, then rerun preflight."))
    lockfile_value = os.environ.get("SECURESPHERE_LOCKFILE_RELATIVE", values.get("SECURESPHERE_LOCKFILE_RELATIVE", "backend/requirements.txt"))
    lockfile_ok = bool(source_ok and (source_path / lockfile_value).is_file())
    results.append(check("Configured lockfile", lockfile_ok,
                         "source lockfile exists" if lockfile_ok else "lockfile missing at configured source path",
                         "For the supplied demo app, set SECURESPHERE_LOCKFILE_RELATIVE=backend/requirements.txt."))

    service_ports = {18000: "api", 19090: "prometheus", 13000: "grafana"}
    for port in PORTS:
        if port_available(port):
            ok, detail = True, "loopback port is available"
        else:
            expected = service_ports.get(port)
            owned = False
            if expected and docker:
                try:
                    matches = integration_containers(expected)
                    target = {"api": 8000, "prometheus": 9090, "grafana": 3000}[expected]
                    bindings = matches[0].get("NetworkSettings", {}).get("Ports", {}).get(f"{target}/tcp") if len(matches) == 1 else None
                    owned = (len(matches) == 1 and matches[0].get("State", {}).get("Running", False)
                             and bindings == [{"HostIp": "127.0.0.1", "HostPort": str(port)}])
                except (RuntimeError, OSError, json.JSONDecodeError):
                    owned = False
            if port == 15010 and docker:
                try:
                    registry = docker_json(["inspect", REGISTRY])
                    labels = registry[0].get("Config", {}).get("Labels") or {}
                    bindings = registry[0].get("NetworkSettings", {}).get("Ports", {}).get("5000/tcp")
                    owned = (len(registry) == 1 and labels.get("securesphere.local") == CLUSTER
                             and registry[0].get("State", {}).get("Running", False)
                             and bindings == [{"HostIp": "127.0.0.1", "HostPort": str(port)}])
                except (RuntimeError, OSError, json.JSONDecodeError):
                    owned = False
            ok, detail = owned, ("in use by the running owned integration service" if owned
                                 else "port is occupied by another process or the service is not ready")
        results.append(check(f"Port {port}", ok, detail,
                             "Stop the process only after identifying its owner, or configure a reviewed dedicated port in the integration."))

    cluster_ok = False
    cluster_detail = "owned Kind control-plane is not provisioned"
    if docker:
        try:
            node = docker_json(["inspect", NODE])
            labels = node[0].get("Config", {}).get("Labels") or {}
            cluster_ok = len(node) == 1 and labels.get("io.x-k8s.kind.cluster") == CLUSTER
            cluster_detail = "owned integration Kind node found" if cluster_ok else "container name exists with a different owner"
        except (RuntimeError, OSError, json.JSONDecodeError):
            pass
    results.append(check("Integration Kind cluster", cluster_ok, cluster_detail,
                         "Run `python start.py --full`; if a foreign cluster uses this name, do not remove it; resolve the name collision first."))

    print(f"\nPreflight: {sum(results)}/{len(results)} checks passed.")
    print("This check is read-only; it does not create, stop, or modify containers, volumes, networks, or clusters.")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

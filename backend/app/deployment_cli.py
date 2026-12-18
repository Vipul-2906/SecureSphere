"""Preflight one Deployment JSON; optionally submit to an explicit Kubernetes context."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

from app.db.session import get_session_factory
from app.services.deployment_verifier import (configured_policy, get_deployment_config,
    pod_release, verify_deployment)


def deployment_identity(document, config):
    if document.get("apiVersion") != "apps/v1" or document.get("kind") != "Deployment":
        raise ValueError("One apps/v1 Deployment is required.")
    metadata = document.get("metadata", {})
    namespace = metadata.get("namespace", "")
    template = document["spec"]["template"]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": template.get("metadata", {}), "spec": template["spec"]}
    return pod_release({"operation": "CREATE", "namespace": namespace,
        "resource": {"group": "", "version": "v1", "resource": "pods"}, "object": pod}, config)


def main():
    parser = argparse.ArgumentParser(description="Verify exact Deployment image approval; optional guarded Kubernetes submission")
    parser.add_argument("--manifest", type=Path, required=True, help="Single Deployment JSON, at most 128 KiB")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="Read-only local verification; no database writes")
    parser.add_argument("--apply", action="store_true", help="Submit the checked manifest; cluster admission must already be installed")
    parser.add_argument("--kubeconfig", type=Path)
    parser.add_argument("--context")
    args = parser.parse_args()
    if args.output.resolve() == args.manifest.resolve():
        parser.error("Output must differ from the manifest.")
    if args.apply and (args.dry_run or not args.kubeconfig or not args.kubeconfig.is_absolute() or not args.context):
        parser.error("--apply requires an explicit absolute --kubeconfig and --context, without --dry-run.")
    if args.kubeconfig and args.output.resolve() == args.kubeconfig.resolve():
        parser.error("Output must differ from the kubeconfig.")
    result = {"policy_decision": "deny", "deployment_executed": False}
    try:
        if args.manifest.stat().st_size > 128 * 1024:
            raise ValueError("Manifest too large")
        content = args.manifest.read_bytes()
        config = get_deployment_config()
        run_id, image, namespace = deployment_identity(json.loads(content), config)
        with get_session_factory()() as session:
            result = verify_deployment(session, run_id=run_id, image=image, namespace=namespace,
                config=config, policy=configured_policy(), dry_run=args.dry_run)
        if args.apply and result["policy_decision"] == "allow":
            executable = shutil.which("kubectl")
            if executable is None:
                raise RuntimeError("kubectl unavailable")
            command = [executable, "--kubeconfig", str(args.kubeconfig), "--context", args.context,
                "--namespace", namespace, "--request-timeout=20s", "apply", "--server-side",
                "--field-manager=securesphere", "-f", "-"]
            for extra in (["--dry-run=server"], []):
                process = subprocess.run(command + extra, input=content, capture_output=True, timeout=60, check=False)
                if process.returncode:
                    raise RuntimeError("Kubernetes submission failed")
            result["deployment_submitted"] = True
            result["deployment_context"] = args.context
    except Exception:
        result.update(policy_decision="deny", error="Deployment verification or Kubernetes submission could not complete safely.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"SecureSphere deployment gate: {result['policy_decision']}")
    return 0 if result["policy_decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())

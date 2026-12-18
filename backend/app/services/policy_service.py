"""Local OPA evaluation with platform-owned policy and fail-closed decisions."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from app.services.signing_verifier import _canonical


OPA_VERSION = "1.23.0"
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class PolicyConfigurationError(RuntimeError):
    pass


def _platform_policy():
    try:
        return (Path(__file__).resolve().parents[1] / "policies/gate.rego").read_bytes()
    except OSError as exc:
        raise PolicyConfigurationError("Platform policy is unavailable.") from exc


@dataclass(frozen=True)
class PolicyConfig:
    opa_path: str = "opa"
    minimum_severity: str = "HIGH"
    timeout_seconds: int = 15
    policy_source: bytes = field(default_factory=_platform_policy)

    def __post_init__(self):
        if self.minimum_severity not in SEVERITIES or not 1 <= self.timeout_seconds <= 60:
            raise PolicyConfigurationError("Invalid verification gate configuration.")

    @property
    def blocked_severities(self):
        return SEVERITIES[SEVERITIES.index(self.minimum_severity):]


def get_policy_config() -> PolicyConfig | None:
    enabled = os.environ.get("SECURESPHERE_POLICY_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise PolicyConfigurationError("SECURESPHERE_POLICY_ENABLED must be true or false.")
    if enabled == "false":
        return None
    return PolicyConfig(os.environ.get("SECURESPHERE_OPA", "opa"),
                        os.environ.get("SECURESPHERE_CONTAINER_MIN_SEVERITY", "HIGH").upper())


def evaluate_gate(evidence: list[dict], errors: list[dict], *, required_stages: list[str],
                  pipeline_run_id: str, config: PolicyConfig) -> dict:
    policy = config.policy_source
    items = []
    for item in evidence:
        details = item.get("details", {})
        items.append({"id": item["evidence_id"], "stage": item["stage"], "status": item["status"],
                      "run_id": item["pipeline_run_id"],
                      "content_sha256": hashlib.sha256(_canonical(item)).hexdigest(),
                      "signatures_verified": details.get("signature_status") == "verified" and details.get("attestation_status") == "verified",
                      "image_bound": details.get("artifact_binding_verified") is True,
                      "deployment_authorized": details.get("deployment_authorized") is True,
                      "severity_counts": details.get("severity_counts", {})})
    data = {"run_id": pipeline_run_id, "required_stages": required_stages, "evidence": items,
            "errors": [{"stage": e["stage"]} for e in errors], "block_severities": list(config.blocked_severities)}
    result = {"policy_id": "securesphere-stage-gate", "policy_version": "1.1.0",
              "stage": required_stages[-1], "decision": "deny", "reasons": ["policy_engine_unavailable"],
              "policy_scope": "verification", "opa_version": OPA_VERSION,
              "policy_sha256": hashlib.sha256(policy).hexdigest(),
              "input_sha256": hashlib.sha256(_canonical(data)).hexdigest(),
              "evidence_ids": [item["evidence_id"] for item in evidence],
              "checked_at": datetime.now(timezone.utc).isoformat()}
    executable = shutil.which(config.opa_path)
    if not executable:
        return result
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
    try:
        with tempfile.TemporaryDirectory(prefix="securesphere-policy-") as temporary:
            root = Path(temporary)
            (root / "gate.rego").write_bytes(policy)
            (root / "input.json").write_bytes(_canonical(data))
            version = subprocess.run([executable, "version"], capture_output=True,
                                     stdin=subprocess.DEVNULL, env=env, timeout=config.timeout_seconds, check=False)
            if version.returncode or not re.search(rb"(?m)^Version: " + OPA_VERSION.encode().replace(b".", rb"\.") + rb"\r?$", version.stdout):
                return result
            command = [executable, "eval", "--fail", "--strict", "--strict-builtin-errors", "--format=json",
                       "--timeout", f"{config.timeout_seconds}s", "--data", str(root / "gate.rego"),
                       "--input", str(root / "input.json"), "data.securesphere.decision"]
            evaluation = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, env=env,
                                        timeout=config.timeout_seconds + 2, check=False)
            if evaluation.returncode or len(evaluation.stdout) > 1024 * 1024:
                return result
            document = json.loads(evaluation.stdout)
            values = document["result"]
            if len(values) != 1 or len(values[0]["expressions"]) != 1:
                return result
            value = values[0]["expressions"][0]["value"]
            if (set(value) != {"allow", "reasons"} or type(value["allow"]) is not bool
                    or not isinstance(value["reasons"], list) or len(value["reasons"]) > 100
                    or not all(isinstance(r, str) and 0 < len(r) <= 200 for r in value["reasons"])
                    or value["allow"] != (len(value["reasons"]) == 0)):
                return result
            result.update(decision="allow" if value["allow"] else "deny", reasons=value["reasons"])
            return result
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        return result

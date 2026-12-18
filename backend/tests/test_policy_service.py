import os
import shutil
import subprocess
from pathlib import Path

import pytest

from app.services.policy_service import PolicyConfig, PolicyConfigurationError, evaluate_gate


RUN = "run-0123456789ab"


@pytest.fixture
def config():
    executable = os.environ.get("SECURESPHERE_TEST_OPA") or shutil.which("opa")
    if not executable:
        pytest.skip("Pinned OPA not configured for real Rego tests")
    return PolicyConfig(executable)


def item(stage="source", **details):
    return {"evidence_id": stage + "-fixture", "stage": stage, "status": "pass", "pipeline_run_id": RUN, "details": details}


@pytest.mark.parametrize("case", ["pass", "warning", "missing", "failed", "wrong_run", "duplicate", "error", "unsigned"])
def test_real_rego_gates_evidence_and_identity(config, case):
    evidence, errors, required = [item()], [], ["source"]
    if case == "warning": evidence[0]["status"] = "warn"
    elif case == "missing": evidence = []
    elif case == "failed": evidence[0]["status"] = "fail"
    elif case == "wrong_run": evidence[0]["pipeline_run_id"] = "run-ffffffffffff"
    elif case == "duplicate": evidence *= 2
    elif case == "error": errors = [{"stage": "source"}]
    elif case == "unsigned": evidence, required = [item("signing")], ["signing"]
    result = evaluate_gate(evidence, errors, required_stages=required, pipeline_run_id=RUN, config=config)
    assert result["decision"] == ("allow" if case in {"pass", "warning"} else "deny"), result
    assert result["reasons"] != ["policy_engine_unavailable"]


@pytest.mark.parametrize("severity", ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL", "missing", "negative"])
def test_real_rego_threshold_and_invalid_counts(config, severity):
    counts = dict.fromkeys(["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"], 0)
    if severity == "missing": counts.pop("LOW")
    elif severity == "negative": counts["HIGH"] = -1
    else: counts[severity] = 1
    result = evaluate_gate([item("container", severity_counts=counts, artifact_binding_verified=True)], [],
                           required_stages=["container"], pipeline_run_id=RUN, config=config)
    assert result["decision"] == ("allow" if severity in {"LOW", "MEDIUM"} else "deny"), result


def test_missing_opa_denies_even_clean_evidence():
    result = evaluate_gate([item()], [], required_stages=["source"], pipeline_run_id=RUN, config=PolicyConfig("nonexistent-opa"))
    assert result["decision"] == "deny"
    assert result["reasons"] == ["policy_engine_unavailable"]


def test_opa_timeout_is_a_deny(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: "opa")
    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired("opa", 1)
    monkeypatch.setattr(subprocess, "run", run)
    result = evaluate_gate([item()], [], required_stages=["source"], pipeline_run_id=RUN, config=PolicyConfig())
    assert result["decision"] == "deny"


def test_policy_input_digest_binds_full_evidence(config):
    evidence = item()
    first = evaluate_gate([evidence], [], required_stages=["source"], pipeline_run_id=RUN, config=config)
    evidence["details"]["commit_hash"] = "a" * 40
    second = evaluate_gate([evidence], [], required_stages=["source"], pipeline_run_id=RUN, config=config)
    assert first["input_sha256"] != second["input_sha256"]
    assert first["policy_sha256"] == second["policy_sha256"]


def test_missing_platform_policy_is_a_controlled_configuration_failure(monkeypatch):
    def unavailable(path):
        raise OSError("policy file missing")
    monkeypatch.setattr(Path, "read_bytes", unavailable)
    with pytest.raises(PolicyConfigurationError, match="unavailable"):
        PolicyConfig()

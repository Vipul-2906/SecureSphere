import re
import uuid

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest

from app.services import pipeline_service
from app.services.build_verifier import BuildConfig
from app.services.signing_verifier import SigningConfig, TrustConfig
from app.services.policy_service import PolicyConfig
from app.services.container_verifier import ContainerConfig
import os


def _source_result(run_id):
    return {
        "evidence_id": "evidence-source-001",
        "pipeline_run_id": run_id,
        "stage": "source",
        "status": "warn",
        "findings_count": 0,
        "tool_name": "gitleaks",
        "summary": "Source verification completed with warnings.",
        "details": {
            "repository": "sample-repository",
            "commit_hash": "a" * 40,
        },
    }


def _dependency_result(run_id):
    return {
        "evidence_id": "evidence-dependency-001",
        "pipeline_run_id": run_id,
        "stage": "dependency",
        "status": "pass",
        "findings_count": 0,
        "tool_name": "osv-scanner",
        "summary": "Dependency verification completed.",
        "details": {
            "lockfile": "requirements.txt",
            "packages_scanned": 12,
        },
    }


def _sbom_result(run_id):
    return {
        "evidence_id": "evidence-sbom-001",
        "pipeline_run_id": run_id,
        "stage": "sbom",
        "status": "pass",
        "findings_count": 0,
        "tool_name": "syft",
        "summary": "SBOM generated and validated.",
        "details": {
            "lockfile": "requirements.txt",
            "sbom_sha256": "b" * 64,
            "validation": {"library_components": 26},
        },
    }


@pytest.fixture
def mocked_pipeline(monkeypatch):
    monkeypatch.setattr(pipeline_service, "_validate_pipeline_inputs", lambda *args: {
        "commit_hash": "a" * 40, "lockfile_sha256": "b" * 64,
    })
    session = MagicMock()
    session.begin.return_value.__enter__.return_value = None

    pipeline_run = SimpleNamespace(
        id=uuid.uuid4(),
        status="created",
        started_at=None,
        completed_at=None,
    )

    monkeypatch.setattr(
        pipeline_service,
        "create_pipeline_run",
        MagicMock(return_value=pipeline_run),
    )
    monkeypatch.setattr(
        pipeline_service,
        "create_evidence_record",
        MagicMock(side_effect=lambda *args, **kwargs: SimpleNamespace(
            id=uuid.uuid4()
        )),
    )
    monkeypatch.setattr(
        pipeline_service,
        "create_audit_event",
        MagicMock(),
    )
    monkeypatch.setattr(
        pipeline_service,
        "verify_dependency_sbom",
        MagicMock(
            side_effect=lambda *args, **kwargs: _sbom_result(
                kwargs["pipeline_run_id"]
            )
        ),
    )

    return session, pipeline_run


def test_pipeline_persists_both_stages_under_one_run_id(
    monkeypatch, mocked_pipeline
):
    session, pipeline_run = mocked_pipeline
    source_mock = MagicMock(
        side_effect=lambda *args, **kwargs: _source_result(
            kwargs["pipeline_run_id"]
        )
    )
    dependency_mock = MagicMock(
        side_effect=lambda *args, **kwargs: _dependency_result(
            kwargs["pipeline_run_id"]
        )
    )

    monkeypatch.setattr(
        pipeline_service, "verify_source_repository", source_mock
    )
    monkeypatch.setattr(
        pipeline_service, "verify_dependency_lockfile", dependency_mock
    )

    result = pipeline_service.run_verification_pipeline(
        session,
        source_repo=Path("/tmp/sample-repository"),
        dependency_lockfile=Path("/tmp/requirements.txt"),
        require_signed_commits=True,
        scanner_path="/usr/local/bin/osv-scanner",
    )

    run_id = result["pipeline_run_id"]

    assert re.fullmatch(r"run-[0-9a-f]{12}", run_id)
    assert result["evidence"][0]["pipeline_run_id"] == run_id
    assert result["evidence"][1]["pipeline_run_id"] == run_id

    source_mock.assert_called_once_with(
        Path("/tmp/sample-repository"),
        require_signed_commits=True,
        pipeline_run_id=run_id,
    )
    dependency_mock.assert_called_once_with(
        Path("/tmp/requirements.txt"),
        scanner_path="/usr/local/bin/osv-scanner",
        pipeline_run_id=run_id,
    )
    pipeline_service.verify_dependency_sbom.assert_called_once_with(
        Path("/tmp/requirements.txt"),
        syft_path=None,
        pipeline_run_id=run_id,
    )

    pipeline_service.create_pipeline_run.assert_called_once()
    assert pipeline_service.create_evidence_record.call_count == 3
    assert pipeline_service.create_audit_event.call_count == 5

    assert pipeline_run.status == "completed"
    assert pipeline_run.started_at is not None
    assert pipeline_run.completed_at is not None

    assert result["status"] == "completed"
    assert result["policy_decision"] == "not_evaluated"
    assert result["evidence_count"] == 3
    assert [item["stage"] for item in result["evidence"]] == [
        "source",
        "dependency",
        "sbom",
    ]

    session.begin.assert_called_once()


def test_pipeline_stores_deterministic_sha256_digests(
    monkeypatch, mocked_pipeline
):
    session, _ = mocked_pipeline
    monkeypatch.setattr(
        pipeline_service,
        "verify_source_repository",
        MagicMock(
            side_effect=lambda *args, **kwargs: _source_result(
                kwargs["pipeline_run_id"]
            )
        ),
    )
    monkeypatch.setattr(
        pipeline_service,
        "verify_dependency_lockfile",
        MagicMock(
            side_effect=lambda *args, **kwargs: _dependency_result(
                kwargs["pipeline_run_id"]
            )
        ),
    )

    pipeline_service.run_verification_pipeline(
        session,
        source_repo=Path("/tmp/repository"),
        dependency_lockfile=Path("/tmp/requirements.txt"),
    )

    evidence_calls = (
        pipeline_service.create_evidence_record.call_args_list
    )

    assert len(evidence_calls) == 3

    for evidence_call in evidence_calls:
        payload = evidence_call.kwargs["payload"]
        digest = evidence_call.kwargs["content_sha256"]

        assert digest == pipeline_service._canonical_evidence_digest(payload)
        assert re.fullmatch(r"[0-9a-f]{64}", digest)


def test_pipeline_rejects_mismatched_stage_run_id(
    monkeypatch, mocked_pipeline
):
    session, _ = mocked_pipeline
    source_result = _source_result("placeholder")
    dependency_result = _dependency_result("incorrect-run-id")

    monkeypatch.setattr(
        pipeline_service,
        "verify_source_repository",
        MagicMock(return_value=source_result),
    )
    monkeypatch.setattr(
        pipeline_service,
        "verify_dependency_lockfile",
        MagicMock(return_value=dependency_result),
    )

    with pytest.raises(
        pipeline_service.PipelineExecutionError,
        match="unexpected pipeline run ID",
    ):
        pipeline_service.run_verification_pipeline(
            session,
            source_repo=Path("/tmp/repository"),
            dependency_lockfile=Path("/tmp/requirements.txt"),
        )

    session.begin.assert_not_called()
    pipeline_service.create_pipeline_run.assert_not_called()


def test_pipeline_records_stage_failure_and_runs_remaining_stage(
    monkeypatch, mocked_pipeline
):
    session, pipeline_run = mocked_pipeline

    source_mock = MagicMock(
        side_effect=RuntimeError("scanner unavailable")
    )
    dependency_mock = MagicMock(
        side_effect=lambda *args, **kwargs: _dependency_result(
            kwargs["pipeline_run_id"]
        )
    )

    monkeypatch.setattr(
        pipeline_service, "verify_source_repository", source_mock
    )
    monkeypatch.setattr(
        pipeline_service, "verify_dependency_lockfile", dependency_mock
    )

    result = pipeline_service.run_verification_pipeline(
        session,
        source_repo=Path("/tmp/repository"),
        dependency_lockfile=Path("/tmp/requirements.txt"),
    )

    source_mock.assert_called_once()
    dependency_mock.assert_called_once()

    assert result["status"] == "failed"
    assert result["evidence_count"] == 2
    assert [item["stage"] for item in result["evidence"]] == [
        "dependency",
        "sbom",
    ]
    assert result["stage_errors"] == [
        {
            "stage": "source",
            "error_type": "RuntimeError",
            "message": "Verification stage could not complete.",
        }
    ]

    assert pipeline_run.status == "failed"
    assert pipeline_run.completed_at is not None
    assert pipeline_service.create_evidence_record.call_count == 2
    assert pipeline_service.create_audit_event.call_count == 5

    event_types = [
        item.kwargs["event_type"]
        for item in pipeline_service.create_audit_event.call_args_list
    ]
    assert event_types.count("pipeline.started") == 1
    assert event_types.count("evidence.persisted") == 2
    assert event_types.count("verification.stage_failed") == 1
    assert event_types.count("pipeline.failed") == 1


def test_pipeline_persists_run_when_both_scanners_fail(
    monkeypatch, mocked_pipeline
):
    session, pipeline_run = mocked_pipeline

    source_mock = MagicMock(side_effect=RuntimeError("source unavailable"))
    dependency_mock = MagicMock(side_effect=TimeoutError("dependency timeout"))

    monkeypatch.setattr(
        pipeline_service, "verify_source_repository", source_mock
    )
    monkeypatch.setattr(
        pipeline_service, "verify_dependency_lockfile", dependency_mock
    )

    result = pipeline_service.run_verification_pipeline(
        session,
        source_repo=Path("/tmp/repository"),
        dependency_lockfile=Path("/tmp/requirements.txt"),
    )

    source_mock.assert_called_once()
    dependency_mock.assert_called_once()

    assert result["status"] == "failed"
    assert result["evidence_count"] == 1
    assert [item["stage"] for item in result["evidence"]] == ["sbom"]
    assert [error["stage"] for error in result["stage_errors"]] == [
        "source",
        "dependency",
    ]

    assert pipeline_run.status == "failed"
    assert pipeline_run.completed_at is not None
    pipeline_service.create_pipeline_run.assert_called_once()
    assert pipeline_service.create_evidence_record.call_count == 1
    assert pipeline_service.create_audit_event.call_count == 5

    event_types = [
        item.kwargs["event_type"]
        for item in pipeline_service.create_audit_event.call_args_list
    ]
    assert event_types.count("verification.stage_failed") == 2
    assert event_types.count("pipeline.failed") == 1


def test_canonical_digest_is_independent_of_dictionary_key_order():
    first = {"stage": "source", "details": {"b": 2, "a": 1}}
    second = {"details": {"a": 1, "b": 2}, "stage": "source"}

    assert (
        pipeline_service._canonical_evidence_digest(first)
        == pipeline_service._canonical_evidence_digest(second)
    )


def test_failed_verdict_makes_run_failed_without_policy_engine(monkeypatch, mocked_pipeline):
    session, run = mocked_pipeline
    def source(*args, **kwargs):
        evidence = _source_result(kwargs["pipeline_run_id"])
        evidence["status"] = "fail"
        evidence["findings_count"] = 1
        return evidence
    monkeypatch.setattr(pipeline_service, "verify_source_repository", source)
    monkeypatch.setattr(pipeline_service, "verify_dependency_lockfile", lambda *a, **kw: _dependency_result(kw["pipeline_run_id"]))
    result = pipeline_service.run_verification_pipeline(session, source_repo=Path("repo"), dependency_lockfile=Path("requirements.txt"))
    assert result["status"] == run.status == "failed"
    assert result["policy_decision"] == "not_evaluated"
    assert result["evidence_count"] == 3
    last_event = pipeline_service.create_audit_event.call_args.kwargs
    assert last_event["event_type"] == "pipeline.failed"
    assert last_event["details"]["failed_stages"] == ["source"]



def test_pipeline_records_sbom_stage_failure_and_keeps_other_evidence(
    monkeypatch, mocked_pipeline
):
    session, pipeline_run = mocked_pipeline
    monkeypatch.setattr(
        pipeline_service,
        "verify_dependency_sbom",
        MagicMock(side_effect=RuntimeError("syft unavailable")),
    )
    monkeypatch.setattr(
        pipeline_service,
        "verify_source_repository",
        MagicMock(
            side_effect=lambda *args, **kwargs: _source_result(
                kwargs["pipeline_run_id"]
            )
        ),
    )
    monkeypatch.setattr(
        pipeline_service,
        "verify_dependency_lockfile",
        MagicMock(
            side_effect=lambda *args, **kwargs: _dependency_result(
                kwargs["pipeline_run_id"]
            )
        ),
    )

    result = pipeline_service.run_verification_pipeline(
        session,
        source_repo=Path("/tmp/repository"),
        dependency_lockfile=Path("/tmp/requirements.txt"),
        syft_path="/usr/local/bin/syft",
    )

    assert result["status"] == "failed"
    assert result["evidence_count"] == 2
    assert [item["stage"] for item in result["evidence"]] == [
        "source",
        "dependency",
    ]
    assert result["stage_errors"] == [{
        "stage": "sbom",
        "error_type": "RuntimeError",
        "message": "Verification stage could not complete.",
    }]
    assert pipeline_run.status == "failed"
    assert pipeline_service.create_audit_event.call_count == 5


@pytest.mark.parametrize("source_fails,build_errors", [(False, False), (True, False), (False, True)])
def test_optional_build_is_linked_or_blocked(monkeypatch, mocked_pipeline, tmp_path, source_fails, build_errors):
    session, run = mocked_pipeline
    monkeypatch.setattr(pipeline_service, "get_build_config", lambda: BuildConfig("sha256:" + "a" * 64, tmp_path))
    def source(*args, **kwargs):
        evidence = _source_result(kwargs["pipeline_run_id"])
        if source_fails:
            evidence["status"] = "fail"
        return evidence
    monkeypatch.setattr(pipeline_service, "verify_source_repository", source)
    monkeypatch.setattr(pipeline_service, "verify_dependency_lockfile", lambda *a, **kw: _dependency_result(kw["pipeline_run_id"]))
    def build(*args, **kwargs):
        if build_errors:
            raise RuntimeError("private build output")
        assert kwargs["commit_hash"] == "a" * 40
        assert kwargs["sbom_sha256"] == "b" * 64
        return {"evidence_id": "build-test001", "pipeline_run_id": kwargs["pipeline_run_id"],
                "stage": "build", "status": "pass", "findings_count": 0,
                "tool_name": "docker-isolated-build", "summary": "Built fixture", "details": {}}
    runner = MagicMock(side_effect=build)
    monkeypatch.setattr(pipeline_service, "verify_secure_build", runner)
    result = pipeline_service.run_verification_pipeline(session, source_repo=Path("repo"), dependency_lockfile=Path("requirements.txt"))
    assert result["status"] == ("failed" if source_fails or build_errors else "completed")
    assert result["policy_decision"] == "not_evaluated"
    if source_fails:
        runner.assert_not_called()
        assert result["evidence"][-1]["details"]["execution_status"] == "blocked"
    elif build_errors:
        assert result["stage_errors"][0]["stage"] == "build"
        assert "private build output" not in str(result)
    else:
        assert result["evidence"][-1]["stage"] == "build"
        assert result["evidence_count"] == 4
    assert pipeline_service.create_pipeline_run.call_args.kwargs["metadata"]["stages"] == ["source", "dependency", "sbom", "build"]


@pytest.mark.parametrize("outcome", ["pass", "prerequisite_failed", "rejected", "tool_error"])
def test_optional_signing_persists_verdict_or_blocks_on_failed_build(monkeypatch, mocked_pipeline, tmp_path, outcome):
    session, run = mocked_pipeline
    monkeypatch.setattr(pipeline_service, "get_build_config", lambda: BuildConfig("sha256:" + "a" * 64, tmp_path))
    monkeypatch.setattr(pipeline_service, "get_signing_config", lambda: SigningConfig(TrustConfig(tmp_path / "trusted.pub"), tmp_path / "signer.key"))
    monkeypatch.setattr(pipeline_service, "verify_source_repository", lambda *a, **kw: _source_result(kw["pipeline_run_id"]))
    monkeypatch.setattr(pipeline_service, "verify_dependency_lockfile", lambda *a, **kw: _dependency_result(kw["pipeline_run_id"]))
    def stage(name, run_id, status):
        return {"evidence_id": name + "-fixture", "pipeline_run_id": run_id, "stage": name, "status": status,
                "findings_count": int(status == "fail"), "tool_name": "controlled-fixture", "summary": "Fixture", "details": {}}
    monkeypatch.setattr(pipeline_service, "verify_secure_build", lambda *a, **kw: stage("build", kw["pipeline_run_id"], "fail" if outcome == "prerequisite_failed" else "pass"))
    def sign(build, **kwargs):
        if outcome == "tool_error":
            raise RuntimeError("private signing diagnostics")
        return stage("signing", build["pipeline_run_id"], "fail" if outcome == "rejected" else "pass")
    signer = MagicMock(side_effect=sign)
    monkeypatch.setattr(pipeline_service, "sign_build_artifacts", signer)
    result = pipeline_service.run_verification_pipeline(session, source_repo=tmp_path / "source", dependency_lockfile=tmp_path / "requirements.txt")
    assert result["status"] == run.status == ("completed" if outcome == "pass" else "failed")
    assert result["evidence_count"] == (4 if outcome == "tool_error" else 5)
    assert result["policy_decision"] == "not_evaluated"
    assert pipeline_service.create_pipeline_run.call_args.kwargs["metadata"]["stages"][-1] == "signing"
    if outcome == "prerequisite_failed":
        signer.assert_not_called()
        assert result["evidence"][-1]["details"]["execution_status"] == "blocked"
    elif outcome == "tool_error":
        assert result["stage_errors"][-1]["stage"] == "signing"
        assert "private signing diagnostics" not in str(result)
    else:
        assert result["evidence"][-1]["stage"] == "signing"


def test_signing_cannot_be_enabled_without_build(monkeypatch, mocked_pipeline, tmp_path):
    monkeypatch.setattr(pipeline_service, "get_signing_config", lambda: SigningConfig(TrustConfig(tmp_path / "public"), tmp_path / "private"))
    with pytest.raises(pipeline_service.PipelineExecutionError, match="configuration"):
        pipeline_service.run_verification_pipeline(mocked_pipeline[0], source_repo=tmp_path, dependency_lockfile=tmp_path / "requirements.txt")


@pytest.mark.parametrize("outcome", ["allow", "vulnerable", "scanner_error", "missing_opa"])
def test_six_stage_gates_stop_or_persist_decisions(monkeypatch, mocked_pipeline, tmp_path, outcome):
    executable = os.environ.get("SECURESPHERE_TEST_OPA")
    if not executable:
        pytest.skip("Pinned OPA required for real pipeline gates")
    session, run = mocked_pipeline
    monkeypatch.setattr(pipeline_service, "get_build_config", lambda: BuildConfig("sha256:" + "a" * 64, tmp_path / "artifacts"))
    monkeypatch.setattr(pipeline_service, "get_signing_config", lambda: SigningConfig(TrustConfig(tmp_path / "trusted.pub"), tmp_path / "signer.key"))
    monkeypatch.setattr(pipeline_service, "get_policy_config", lambda: PolicyConfig("missing-opa" if outcome == "missing_opa" else executable))
    monkeypatch.setattr(pipeline_service, "get_container_config", lambda: ContainerConfig("sha256:" + "a" * 64, "sha256:" + "b" * 64, tmp_path / "cache", tmp_path / "images"))
    monkeypatch.setattr(pipeline_service, "verify_source_repository", lambda *a, **kw: _source_result(kw["pipeline_run_id"]))
    monkeypatch.setattr(pipeline_service, "verify_dependency_lockfile", lambda *a, **kw: _dependency_result(kw["pipeline_run_id"]))
    def evidence(name, run_id):
        return {"evidence_id": name + "-test", "pipeline_run_id": run_id, "stage": name, "status": "pass", "findings_count": 0,
            "tool_name": "controlled-fixture", "summary": "Fixture", "details": {"signature_status": "verified", "attestation_status": "verified"}}
    monkeypatch.setattr(pipeline_service, "verify_secure_build", lambda *a, **kw: evidence("build", kw["pipeline_run_id"]))
    monkeypatch.setattr(pipeline_service, "sign_build_artifacts", lambda build, **kw: evidence("signing", build["pipeline_run_id"]))
    def scan(*args, **kwargs):
        if outcome == "scanner_error": raise RuntimeError("private Trivy output")
        item = evidence("container", kwargs["expected_run_id"])
        counts = dict.fromkeys(["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"], 0)
        counts["HIGH"] = int(outcome == "vulnerable")
        item["details"].update(artifact_binding_verified=True, severity_counts=counts)
        return item
    scanner = MagicMock(side_effect=scan)
    monkeypatch.setattr(pipeline_service, "verify_container_release", scanner)
    monkeypatch.setattr(pipeline_service, "create_policy_decision", MagicMock(side_effect=lambda *a, **kw: SimpleNamespace(id=uuid.uuid4())))
    for name in ["add_evidence_to_policy_decision", "finalize_policy_decision"]:
        monkeypatch.setattr(pipeline_service, name, MagicMock())
    result = pipeline_service.run_verification_pipeline(session, source_repo=tmp_path, dependency_lockfile=tmp_path / "requirements.txt")
    assert result["policy_decision"] == ("allow" if outcome == "allow" else "deny")
    assert result["status"] == ("completed" if outcome == "allow" else "failed")
    assert len(result["policy_evaluations"]) == pipeline_service.create_policy_decision.call_count
    if outcome == "missing_opa": scanner.assert_not_called()
    else: assert len(result["policy_evaluations"]) == 6

import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from app.services import signing_verifier as signing


RUN = "run-0123456789ab"
COMMIT = "a" * 40
PASSWORD = "ephemeral-test-key-only"


def build_evidence(content=b"controlled wheel"):
    profile = {"image": "sha256:" + "b" * 64, "command": ["python", "-m", "build"],
               "timeout_seconds": 300, "max_artifact_bytes": 128 * 1024 * 1024, "sandbox_version": "1"}
    return {"evidence_id": "build-fixture", "pipeline_run_id": RUN, "stage": "build", "status": "pass",
            "findings_count": 0, "tool_name": "docker-isolated-build", "summary": "Controlled build evidence",
            "checked_at": "2026-12-05T10:01:00+00:00", "policy_decision": "not_evaluated",
            "details": {"commit_hash": COMMIT, "input_identity": {"commit_hash": COMMIT},
                        "sbom_sha256": "c" * 64, "source_archive_sha256": "d" * 64,
                        "started_at": "2026-12-05T10:00:00+00:00", "build_profile": profile,
                        "build_profile_sha256": signing._digest(profile),
                        "artifacts": [{"path": "nested/package.whl", "size_bytes": len(content),
                                       "sha256": hashlib.sha256(content).hexdigest()}]}}


@pytest.fixture(scope="session")
def cosign_keys(tmp_path_factory):
    executable = os.environ.get("SECURESPHERE_TEST_COSIGN") or shutil.which("cosign")
    if not executable:
        pytest.skip("Pinned Cosign not configured for cryptographic integration tests")
    root = tmp_path_factory.mktemp("test-signing-keys")
    env = os.environ.copy()
    env["COSIGN_PASSWORD"] = PASSWORD
    for name in ("trusted", "other"):
        subprocess.run([executable, "generate-key-pair", "--output-key-prefix", str(root / name)],
                       env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30, check=True)
    return str(executable), root


@pytest.fixture
def signed_release(tmp_path, monkeypatch, cosign_keys):
    executable, keys = cosign_keys
    root = tmp_path / "stored"
    source = tmp_path / "source"
    source.mkdir()
    artifact = root / RUN / "nested/package.whl"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"controlled wheel")
    config = signing.SigningConfig(signing.TrustConfig(keys / "trusted.pub", executable), keys / "trusted.key")
    monkeypatch.setenv("COSIGN_PASSWORD", PASSWORD)
    evidence = build_evidence()
    result = signing.sign_build_artifacts(evidence, config=config, artifact_root=root, source_repo=source)
    assert result["status"] == "pass", result
    return root / RUN, config.trust, evidence, result


def verify(directory, trust, **kwargs):
    return signing.verify_signed_build(directory, config=trust, expected_run_id=kwargs.get("run_id", RUN),
                                       expected_commit=kwargs.get("commit", COMMIT))


def test_real_signatures_and_public_key_only_verification(signed_release, monkeypatch):
    directory, trust, _, signed = signed_release
    monkeypatch.delenv("COSIGN_PASSWORD")
    result = verify(directory, trust)
    assert result["status"] == "pass"
    assert result["details"]["signature_status"] == result["details"]["attestation_status"] == "verified"
    assert result["details"]["workflow_identity_verified"] is False
    assert result["details"]["transparency_log_verified"] is False
    assert result["policy_decision"] == "not_evaluated"
    for key, name in [("signature_bundle", "0000.signature.sigstore.json"), ("attestation_bundle", "0000.attestation.sigstore.json")]:
        path = directory / signing.METADATA_DIRECTORY / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == signed["details"]["bundles"][0][key + "_sha256"]


@pytest.mark.parametrize("attack", ["artifact", "signature", "attestation", "missing_signature", "unsigned", "extra_file",
                                  "provenance", "other_run", "other_commit", "other_builder"])
def test_real_verification_rejects_tampering_or_substitution(signed_release, attack):
    directory, trust, _, _ = signed_release
    metadata = directory / signing.METADATA_DIRECTORY
    kwargs = {}
    if attack == "artifact":
        (directory / "nested/package.whl").write_bytes(b"x" * len(b"controlled wheel"))
    elif attack == "signature":
        path = metadata / "0000.signature.sigstore.json"
        bundle = json.loads(path.read_bytes())
        bundle["messageSignature"]["signature"] = base64.b64encode(b"invalid signature").decode()
        path.write_text(json.dumps(bundle))
    elif attack == "attestation":
        path = metadata / "0000.attestation.sigstore.json"
        bundle = json.loads(path.read_bytes())
        statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        statement["predicate"]["runDetails"]["builder"]["id"] = "urn:attacker:builder"
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
        path.write_text(json.dumps(bundle))
    elif attack == "missing_signature":
        (metadata / "0000.signature.sigstore.json").unlink()
    elif attack == "unsigned":
        shutil.rmtree(metadata)
    elif attack == "extra_file":
        (directory / "injected.whl").write_bytes(b"not signed")
    elif attack == "provenance":
        path = metadata / "release.json"
        manifest = json.loads(path.read_bytes())
        manifest["build_evidence"]["details"]["sbom_sha256"] = "e" * 64
        path.write_text(json.dumps(manifest))
    elif attack == "other_run":
        kwargs["run_id"] = "run-ffffffffffff"
    elif attack == "other_commit":
        kwargs["commit"] = "f" * 40
    elif attack == "other_builder":
        trust = signing.TrustConfig(trust.public_key, trust.cosign_path, "urn:different:builder")
    result = verify(directory, trust, **kwargs)
    assert result["status"] == "fail", result
    if attack in {"provenance", "other_builder"}:
        assert result["details"]["rejection_reason"] == "provenance_binding_mismatch"


def test_real_verification_rejects_an_untrusted_key(signed_release, cosign_keys):
    directory, trust, _, _ = signed_release
    result = verify(directory, signing.TrustConfig(cosign_keys[1] / "other.pub", trust.cosign_path))
    assert result["status"] == "fail"
    assert result["details"]["rejection_reason"] == "signature_or_attestation_not_trusted"


def test_mismatched_signing_key_does_not_publish_metadata(tmp_path, cosign_keys, monkeypatch):
    executable, keys = cosign_keys
    root = tmp_path / "stored"
    path = root / RUN / "nested/package.whl"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"controlled wheel")
    config = signing.SigningConfig(signing.TrustConfig(keys / "trusted.pub", executable), keys / "other.key")
    monkeypatch.setenv("COSIGN_PASSWORD", PASSWORD)
    result = signing.sign_build_artifacts(build_evidence(), config=config, artifact_root=root, source_repo=tmp_path / "source")
    assert result["status"] == "fail"
    assert not (root / RUN / signing.METADATA_DIRECTORY).exists()


@pytest.mark.parametrize("name", ["../outside", "/root", "C:/file", "a\\file", "a//file", "./file", ".git/config"])
def test_unsafe_artifact_paths_are_rejected(name):
    with pytest.raises(signing.ArtifactRejected):
        signing._relative(name)


@pytest.mark.parametrize("mutation", ["reserved", "duplicate", "too_many", "digest", "profile", "failed_build"])
def test_invalid_build_evidence_is_rejected(mutation):
    evidence = build_evidence()
    artifacts = evidence["details"]["artifacts"]
    if mutation == "reserved":
        artifacts[0]["path"] = signing.METADATA_DIRECTORY + "/injected"
    elif mutation == "duplicate":
        artifacts.append(deepcopy(artifacts[0]))
    elif mutation == "too_many":
        artifacts *= 65
    elif mutation == "digest":
        artifacts[0]["sha256"] = "bad"
    elif mutation == "profile":
        evidence["details"]["build_profile"]["command"] = ["unapproved"]
    else:
        evidence["status"] = "fail"
    with pytest.raises(signing.ArtifactRejected):
        signing._build_inputs(evidence, RUN, COMMIT)


@pytest.mark.parametrize("content", [b'{"x":1,"x":2}', b'{"x":NaN}', b'not json', b'x' * (signing.MAX_JSON_BYTES + 1)])
def test_ambiguous_or_oversized_metadata_is_rejected(tmp_path, content):
    path = tmp_path / "release.json"
    path.write_bytes(content)
    with pytest.raises(signing.ArtifactRejected):
        signing._json_file(path)


def test_signing_configuration_is_explicit_and_requires_external_keys(tmp_path, monkeypatch):
    assert signing.get_signing_config() is None
    monkeypatch.setenv("SECURESPHERE_SIGNING_ENABLED", "true")
    with pytest.raises(signing.SigningVerificationError):
        signing.get_signing_config()
    key = tmp_path / "key"
    key.write_bytes(b"private-key-placeholder")
    with pytest.raises(signing.SigningVerificationError, match="outside"):
        signing._key_bytes(key, (tmp_path,))
    monkeypatch.setenv("SECURESPHERE_SIGNING_ENABLED", "yes")
    with pytest.raises(signing.SigningVerificationError):
        signing.get_signing_config()


def test_cosign_children_receive_only_required_environment_and_timeout(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURESPHERE_API_KEY", "never-forward")
    monkeypatch.setenv("SECURESPHERE_DATABASE_URL", "never-forward")
    monkeypatch.setenv("COSIGN_PASSWORD", "test-password")
    monkeypatch.setattr(signing.shutil, "which", lambda _: "cosign")
    calls = []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        assert "SECURESPHERE_API_KEY" not in kwargs["env"]
        assert "SECURESPHERE_DATABASE_URL" not in kwargs["env"]
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, json.dumps({"gitVersion": signing.COSIGN_VERSION}).encode(), b"")
        assert kwargs["env"].get("COSIGN_PASSWORD") == ("test-password" if command[1] == "sign-blob" else None)
        if command[1] == "verify-blob":
            raise subprocess.TimeoutExpired(command, 1)
        return subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(signing.subprocess, "run", run)
    runner = signing._Cosign(signing.TrustConfig(tmp_path / "trusted.pub"), tmp_path)
    runner.run("sign-blob", signing=True)
    with pytest.raises(signing.SigningVerificationError, match="limit"):
        runner.run("verify-blob")
    assert len(calls) == 3


def test_unsigned_release_fails_before_external_tool_execution(tmp_path):
    public = tmp_path / "trusted.pub"
    public.write_bytes(b"controlled test trust")
    directory = tmp_path / "unsigned"
    directory.mkdir()
    result = verify(directory, signing.TrustConfig(public, "nonexistent-tool"))
    assert result["status"] == "fail"

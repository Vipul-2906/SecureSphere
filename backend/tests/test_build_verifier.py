import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

from app.services import build_verifier as build


def archive(path, entries):
    with tarfile.open(path, "w") as output:
        for name, payload, kind in entries:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.size = len(payload) if kind == tarfile.REGTYPE else 0
            entry.linkname = "../outside"
            output.addfile(entry, io.BytesIO(payload) if entry.isfile() else None)


@pytest.mark.parametrize("image", ["python:latest", "python:3.12", "sha256:bad", "--privileged"])
def test_build_rejects_mutable_or_invalid_images(tmp_path, image):
    with pytest.raises(build.BuildVerificationError, match="pinned"):
        build.BuildConfig(image=image, artifact_root=tmp_path)


def test_build_configuration_is_opt_in_and_strict(tmp_path, monkeypatch):
    assert build.get_build_config() is None
    monkeypatch.setenv("SECURESPHERE_BUILD_ENABLED", "true")
    monkeypatch.setenv("SECURESPHERE_BUILD_IMAGE", "sha256:" + "a" * 64)
    monkeypatch.setenv("SECURESPHERE_ARTIFACT_ROOT", str(tmp_path))
    assert build.get_build_config().command[0] == "python"
    monkeypatch.setenv("SECURESPHERE_BUILD_COMMAND", '"shell command"')
    with pytest.raises(build.BuildVerificationError):
        build.get_build_config()


@pytest.mark.parametrize("name,kind", [
    ("../escape.whl", tarfile.REGTYPE), ("/escape.whl", tarfile.REGTYPE),
    ("C:/escape.whl", tarfile.REGTYPE), ("a\\escape.whl", tarfile.REGTYPE),
    (".git/config", tarfile.REGTYPE), ("link.whl", tarfile.SYMTYPE),
    ("link.whl", tarfile.LNKTYPE), ("pipe", tarfile.FIFOTYPE),
])
def test_artifact_archive_rejects_unsafe_entries(tmp_path, name, kind):
    bundle = tmp_path / "artifacts.tar"
    archive(bundle, [(name, b"content", kind)])
    with pytest.raises(build.BuildVerificationError):
        build._extract_regular_archive(bundle, tmp_path / "output", 100)


def test_artifacts_are_hashed_and_bounded(tmp_path):
    bundle = tmp_path / "artifacts.tar"
    archive(bundle, [("package.whl", b"artifact", tarfile.REGTYPE)])
    result = build._extract_regular_archive(bundle, tmp_path / "output", 100)
    assert result == [{"path": "package.whl", "size_bytes": 8, "sha256": hashlib.sha256(b"artifact").hexdigest()}]
    with pytest.raises(build.BuildVerificationError, match="size"):
        build._extract_regular_archive(bundle, tmp_path / "oversize", 1)


def test_duplicate_and_empty_artifacts_rejected(tmp_path):
    bundle = tmp_path / "artifacts.tar"
    archive(bundle, [("a", b"a", tarfile.REGTYPE)] * 2)
    with pytest.raises(build.BuildVerificationError, match="duplicate"):
        build._extract_regular_archive(bundle, tmp_path / "duplicates", 100)
    archive(bundle, [])
    with pytest.raises(build.BuildVerificationError, match="no files"):
        build._extract_regular_archive(bundle, tmp_path / "empty", 100)


def test_binary_capture_has_size_and_time_limits(tmp_path):
    result = tmp_path / "result"
    assert build._capture_stream([sys.executable, "-c", "print('hello')"], result, 5, 100) == 0
    with pytest.raises(build.BuildVerificationError, match="size limit"):
        build._capture_stream([sys.executable, "-c", "print('x'*10000)"], result, 5, 100)
    with pytest.raises(build.BuildVerificationError, match="time limit"):
        build._capture_stream([sys.executable, "-c", "import time; time.sleep(10)"], result, 1, 100)


@pytest.mark.parametrize("fail_build", [False, True])
def test_build_enforces_isolation_and_cleans_up(tmp_path, monkeypatch, fail_build):
    repo = tmp_path / "repo"
    repo.mkdir()
    root = tmp_path / "stored"
    commands = []
    monkeypatch.setattr(build.shutil, "which", lambda _: "docker")
    def run(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stdout=b"100644 blob abc\tfile.py\n")
    monkeypatch.setattr(build.subprocess, "run", run)
    def capture(command, output, timeout, limit):
        commands.append(command)
        if command[0] == "git":
            archive(output, [("file.py", b"pass", tarfile.REGTYPE)])
        else:
            assert "--network=none" in command
            assert "--read-only" in command
            assert "--cap-drop=ALL" in command
            assert "--security-opt=no-new-privileges:true" in command
            assert "--pull=never" in command
            assert "10001:10001" in command
            assert not any("docker.sock" in arg for arg in command)
            if fail_build:
                raise build.BuildVerificationError("Build operation exceeded its time limit.")
            archive(output, [("package.whl", b"artifact", tarfile.REGTYPE)])
        return 0
    monkeypatch.setattr(build, "_capture_stream", capture)
    kwargs = dict(commit_hash="a" * 40, pipeline_run_id="run-0123456789ab", input_identity={},
                  sbom_sha256="b" * 64, config=build.BuildConfig("sha256:" + "c" * 64, root))
    if fail_build:
        with pytest.raises(build.BuildVerificationError, match="time limit"):
            build.verify_secure_build(repo, **kwargs)
        assert not (root / "run-0123456789ab").exists()
    else:
        evidence = build.verify_secure_build(repo, **kwargs)
        assert evidence["status"] == "pass"
        assert evidence["details"]["sbom_sha256"] == "b" * 64
        assert (root / "run-0123456789ab/package.whl").read_bytes() == b"artifact"
    assert any(command[:3] == ["docker", "rm", "-f"] for command in commands)

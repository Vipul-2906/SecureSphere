"""Exercise demo configuration with real inert metadata, without starting Docker."""
import importlib.util
import io
from pathlib import Path
import subprocess
import tarfile

import pytest

from app.services import sbom_verifier
from test_sbom_verifier import _fixture_files, _install_fake_syft


ROOT = Path(__file__).resolve().parents[2]
RUNTIME_IMAGE = "sha256:" + "a" * 64


@pytest.fixture
def launcher():
    spec = importlib.util.spec_from_file_location("securesphere_sbom_demo_test", ROOT / "deployment/local_stack.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def metadata_archive(entries, *, kind=tarfile.REGTYPE):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, text in entries:
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            info.linkname = "/outside"
            archive.addfile(info, io.BytesIO(data) if info.size else None)
    return buffer.getvalue()


@pytest.mark.parametrize("runtime_version,expected_status", [("0.143.0", "pass"), ("0.0", "fail")])
def test_default_demo_config_checks_extracted_runtime_metadata(
        tmp_path, monkeypatch, launcher, runtime_version, expected_status):
    """The exact environment returned to up() compares extracted metadata, not lockfile copies."""
    lockfile, bom = _fixture_files(tmp_path)
    _install_fake_syft(monkeypatch, bom)
    payload = metadata_archive([
        ("fastapi.dist-info/METADATA", f"Name: fastapi\nVersion: {runtime_version}\n"),
        ("sqlalchemy.dist-info/METADATA", "Name: sqlalchemy\nVersion: 2.1.8\n"),
    ])
    commands = []
    def extract(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, payload, b"")
    # Both modules use subprocess; intercept only extraction and leave fake Syft in place.
    syft_run = sbom_verifier.subprocess.run
    monkeypatch.setattr(launcher.subprocess, "run", lambda command, **kwargs:
                        extract(command, **kwargs) if command[0] == "docker" else syft_run(command, **kwargs))
    monkeypatch.setattr(launcher, "daemon_path", lambda path: str(path))
    settings = launcher.prepare_runtime_inventory(tmp_path, RUNTIME_IMAGE)
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    result = sbom_verifier.verify_dependency_sbom(lockfile)
    assert result["status"] == expected_status
    validation = result["details"]["validation"]
    assert validation["scope"] == "lockfile_and_installed_inventory"
    assert validation["independent_inventory_verified"] is (expected_status == "pass")
    assert "not an independent dependency resolution" in validation["installed_inventory"]["scope_limit"]
    assert (Path(settings["SECURESPHERE_SBOM_SITE_PACKAGES"]) / "fastapi.dist-info/METADATA").read_text().endswith(
        f"Version: {runtime_version}\n")
    assert commands[0][:8] == ["docker", "run", "--rm", "--network", "none", "--read-only", "--entrypoint", "python"]
    assert commands[0][8:10] == [RUNTIME_IMAGE, "-I"]


@pytest.mark.parametrize("name,kind", [
    ("../outside/METADATA", tarfile.REGTYPE),
    ("package.dist-info/../../outside", tarfile.REGTYPE),
    ("package.dist-info/entry_points.txt", tarfile.REGTYPE),
    ("package.dist-info/METADATA", tarfile.SYMTYPE),
    ("package.dist-info/METADATA", tarfile.LNKTYPE),
])
def test_demo_inventory_rejects_unsafe_archive(tmp_path, monkeypatch, launcher, name, kind):
    payload = metadata_archive([(name, "Name: package\nVersion: 1.0\n")], kind=kind)
    monkeypatch.setattr(launcher.subprocess, "run", lambda *args, **kwargs:
                        subprocess.CompletedProcess(args, 0, payload, b""))
    with pytest.raises(RuntimeError, match="invalid entry"):
        launcher.prepare_runtime_inventory(tmp_path, RUNTIME_IMAGE)
    assert not list((tmp_path / "inventory").iterdir())


@pytest.mark.parametrize("entries,match", [
    ([], "empty"),
    ([("package.dist-info/METADATA", "Name: package\nVersion: 1\n")] * 2, "invalid entry"),
])
def test_demo_inventory_rejects_empty_or_duplicate_metadata(tmp_path, monkeypatch, launcher, entries, match):
    payload = metadata_archive(entries)
    monkeypatch.setattr(launcher.subprocess, "run", lambda *args, **kwargs:
                        subprocess.CompletedProcess(args, 0, payload, b""))
    with pytest.raises(RuntimeError, match=match):
        launcher.prepare_runtime_inventory(tmp_path, RUNTIME_IMAGE)


def test_demo_inventory_rejects_mutable_image_before_docker(tmp_path, monkeypatch, launcher):
    monkeypatch.setattr(launcher.subprocess, "run", lambda *args, **kwargs: pytest.fail("Must not start Docker"))
    with pytest.raises(RuntimeError, match="immutable"):
        launcher.prepare_runtime_inventory(tmp_path, "runtime:latest")

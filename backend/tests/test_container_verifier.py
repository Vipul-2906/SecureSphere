from copy import deepcopy
from datetime import datetime, timezone, timedelta
import io
import json
from pathlib import Path
import stat
import zipfile

import pytest

from app.services import container_verifier as container


IMAGE = "sha256:" + "a" * 64


def report(severity=None):
    return {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"ImageID": IMAGE},
            "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "test", "Version": "1.0"}],
                         "Vulnerabilities": [] if severity is None else [{"VulnerabilityID": "CVE-test", "PkgName": "test", "InstalledVersion": "1.0", "Severity": severity}]}]}


@pytest.mark.parametrize("severity,blocked", [(None, 0), ("LOW", 0), ("MEDIUM", 0), ("HIGH", 1), ("CRITICAL", 1), ("UNKNOWN", 1)])
def test_image_report_severity_gate_preserves_findings(severity, blocked):
    counts, findings, blocked_count = container._parse_report(report(severity), IMAGE, "HIGH")
    assert blocked_count == blocked
    assert sum(counts.values()) == int(severity is not None)
    assert len(findings) == int(severity is not None)


@pytest.mark.parametrize("failure", ["wrong_image", "no_results", "no_packages", "invalid_severity", "missing_version", "bad_schema"])
def test_incomplete_or_mismatched_reports_fail_closed(failure):
    data = report("HIGH")
    if failure == "wrong_image": data["Metadata"]["ImageID"] = "sha256:" + "b" * 64
    elif failure == "no_results": data["Results"] = []
    elif failure == "no_packages": data["Results"][0]["Packages"] = []
    elif failure == "invalid_severity": data["Results"][0]["Vulnerabilities"][0]["Severity"] = "none"
    elif failure == "missing_version": data["Results"][0]["Vulnerabilities"][0].pop("InstalledVersion")
    else: data["SchemaVersion"] = 1
    with pytest.raises(container.ContainerVerificationError):
        container._parse_report(data, IMAGE, "HIGH")


@pytest.mark.parametrize("entry", ["../escape", "/escape", "a.pth", "package.data/purelib/x.py", "native.so", "symlink"])
def test_unsafe_wheels_do_not_extract_code_outside_context(tmp_path, entry):
    wheel = tmp_path / "package.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        info = zipfile.ZipInfo(entry)
        if entry == "symlink": info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "outside")
    with pytest.raises(RuntimeError):
        container._unpack_wheel(wheel, tmp_path / "context")
    assert not (tmp_path / "escape").exists()


def test_pure_wheel_is_copied_without_import_or_install(tmp_path):
    wheel = tmp_path / "package.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("app/__init__.py", "raise RuntimeError('must never import on host')")
        archive.writestr("test-1.0.dist-info/WHEEL", "Root-Is-Purelib: true\nTag: py3-none-any\n")
    container._unpack_wheel(wheel, tmp_path / "context")
    assert (tmp_path / "context/app/__init__.py").is_file()


@pytest.mark.parametrize("age", [0, 100, -2])
def test_database_age_is_enforced_and_bytes_are_bound(tmp_path, age):
    root = tmp_path / "cache/db"
    root.mkdir(parents=True)
    (root / "trivy.db").write_bytes(b"controlled DB fixture")
    (root / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": (datetime.now(timezone.utc) - timedelta(hours=age)).isoformat()}))
    config = container.ContainerConfig(IMAGE, IMAGE, tmp_path / "cache", tmp_path / "output")
    if age:
        with pytest.raises(container.ContainerVerificationError): container._database_identity(config)
    else:
        first = container._database_identity(config)
        (root / "trivy.db").write_bytes(b"different fixture")
        assert first != container._database_identity(config)


@pytest.mark.parametrize("reference", ["python:latest", "python:3.12", "--privileged"])
def test_container_images_must_be_immutable(tmp_path, reference):
    with pytest.raises(RuntimeError): container.ContainerConfig(reference, IMAGE, tmp_path / "cache", tmp_path / "output")

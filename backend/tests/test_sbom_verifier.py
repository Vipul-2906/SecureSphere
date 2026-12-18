import hashlib
import json
import subprocess
from copy import deepcopy

from pathlib import Path

import pytest

from app.services import sbom_verifier


def _fixture_files(tmp_path, packages=None, digest_matches=True):
    packages = packages or {
        "fastapi": "0.143.0",
        "sqlalchemy": "2.1.8",
    }

    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(
        "".join(f"{name}=={version}\n" for name, version in packages.items()),
        encoding="utf-8",
    )

    digest = hashlib.sha256(lockfile.read_bytes()).hexdigest()
    bom_digest = digest if digest_matches else "0" * 64

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "component": {
                "type": "file",
                "name": "requirements.txt",
                "version": f"sha256:{bom_digest}",
            }
        },
        "components": [
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name}@{version}",
            }
            for name, version in packages.items()
        ] + [
            {
                "type": "file",
                "name": "/requirements.txt",
            }
        ],
    }
    return lockfile, bom


def _spdx_fixture(packages, digest, source_name="requirements.txt"):
    root_id, file_id = "SPDXRef-Root", "SPDXRef-Source"
    source_checksum = [{"algorithm": "SHA256", "checksumValue": digest}]
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": source_name, "documentNamespace": "https://example.test/sbom/fixture",
        "creationInfo": {"created": "2026-12-08T00:00:00Z", "creators": ["Tool: syft-1.57.1"]},
        "packages": [{"SPDXID": root_id, "name": source_name, "primaryPackagePurpose": "FILE",
                      "versionInfo": "sha256:" + digest, "checksums": source_checksum}]
                    + [{"SPDXID": "SPDXRef-" + name, "name": name, "versionInfo": version}
                       for name, version in packages.items()],
        "files": [{"SPDXID": file_id, "fileName": source_name, "checksums": source_checksum}],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id},
            {"spdxElementId": root_id, "relationshipType": "DESCRIBES", "relatedSpdxElement": file_id},
        ] + [{"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-" + name}
             for name in packages],
    }


def _install_fake_syft(monkeypatch, bom, spdx_transform=None):
    captured = {}

    monkeypatch.setattr(
        sbom_verifier.shutil,
        "which",
        lambda path: "/usr/bin/syft",
    )

    def fake_run(command, **kwargs):
        captured["commands"] = captured.get("commands", []) + [command]
        captured["env"] = kwargs["env"]
        captured["timeout"] = kwargs["timeout"]

        if command[1] == "version":
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="Application: syft\nVersion: 1.57.1\n",
                stderr="",
            )

        output_arg = next(
            item for item in command
            if item.startswith("cyclonedx-json=")
        )
        output_path = Path(output_arg.split("=", 1)[1])
        output_path.write_text(json.dumps(bom), encoding="utf-8")
        scan_input = Path(command[2].removeprefix("file:"))
        packages = dict(line.split("==") for line in scan_input.read_text().splitlines())
        spdx = _spdx_fixture(packages, hashlib.sha256(scan_input.read_bytes()).hexdigest(), scan_input.name)
        if spdx_transform:
            spdx = spdx_transform(spdx)
        spdx_path = Path(next(item for item in command if item.startswith("spdx-json=")).split("=", 1)[1])
        if spdx is not None:
            spdx_path.write_text(json.dumps(spdx), encoding="utf-8")

        return subprocess.CompletedProcess(
            command,
            0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(
        sbom_verifier.subprocess,
        "run",
        fake_run,
    )
    return captured


def test_sbom_verifier_generates_and_validates_cyclonedx(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path)
    captured = _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(
        lockfile,
        pipeline_run_id="run-test001",
    )

    assert result["stage"] == "sbom"
    assert result["pipeline_run_id"] == "run-test001"
    assert result["status"] == "warn"
    assert result["details"]["validation"]["independent_inventory_verified"] is False
    assert result["findings_count"] == 0
    assert result["tool_name"] == "syft"
    assert result["details"]["validation"]["library_components"] == 2
    assert result["details"]["validation"]["lockfile_digest_matches"] is True
    assert result["details"]["sbom"]["bomFormat"] == "CycloneDX"
    assert len(result["details"]["sbom_sha256"]) == 64
    assert result["details"]["sbom_sha256"] == hashlib.sha256(json.dumps(bom).encode()).hexdigest()
    assert result["details"]["sbom_format"] == "cyclonedx-json"
    assert result["details"]["spdx_sbom"]["spdxVersion"] == "SPDX-2.3"
    assert len(result["details"]["spdx_sha256"]) == 64
    assert result["details"]["spdx_validation"]["lockfile_digest_matches"] is True
    assert result["details"]["validation"]["formats_verified"] is True

    scan_command = captured["commands"][1]
    assert scan_command[1] == "scan"
    assert "--parallelism" in scan_command
    assert "1" in scan_command
    assert "+python-package-cataloger" in scan_command
    assert sum(argument == "-o" for argument in scan_command) == 2
    assert captured["env"]["GOMEMLIMIT"] == "256MiB"
    assert captured["env"]["GOMAXPROCS"] == "1"
    assert captured["timeout"] == 180


def test_sbom_verifier_detects_missing_package(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"] = [
        component
        for component in bom["components"]
        if component.get("name") != "sqlalchemy"
    ]
    _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(lockfile)

    assert result["status"] == "fail"
    assert result["findings_count"] == 1
    assert result["details"]["validation"]["missing_packages"] == [
        "sqlalchemy"
    ]


def test_sbom_verifier_detects_unexpected_package(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"].append({
        "type": "library",
        "name": "unexpected-package",
        "version": "1.0.0",
    })
    _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(lockfile)

    assert result["status"] == "fail"
    assert result["details"]["validation"]["unexpected_packages"] == [
        "unexpected-package"
    ]


def test_sbom_verifier_detects_version_mismatch(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"][0]["version"] = "9.9.9"
    _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(lockfile)

    assert result["status"] == "fail"
    assert result["details"]["validation"]["version_mismatches"]


def test_sbom_verifier_detects_lockfile_digest_mismatch(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path, digest_matches=False)
    _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(lockfile)

    assert result["status"] == "fail"
    assert result["details"]["validation"]["lockfile_digest_matches"] is False


def test_sbom_verifier_rejects_non_pinned_requirement(tmp_path):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("fastapi>=0.115\n", encoding="utf-8")

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="unsupported entry",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_rejects_missing_lockfile(tmp_path):
    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="does not exist",
    ):
        sbom_verifier.verify_dependency_sbom(
            tmp_path / "missing-requirements.txt"
        )


def test_sbom_verifier_rejects_missing_syft(tmp_path, monkeypatch):
    lockfile, _ = _fixture_files(tmp_path)
    monkeypatch.setattr(sbom_verifier.shutil, "which", lambda _: None)

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="Syft is not installed",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_rejects_bom_without_source_file_component(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"] = [
        component
        for component in bom["components"]
        if component.get("type") != "file"
    ]
    _install_fake_syft(monkeypatch, bom)

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="configured lockfile",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_rejects_duplicate_library_components(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"].append({
        "type": "library",
        "name": "fastapi",
        "version": "0.143.0",
    })
    _install_fake_syft(monkeypatch, bom)

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="duplicate library",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_reports_syft_timeout(tmp_path, monkeypatch):
    lockfile, _ = _fixture_files(tmp_path)
    monkeypatch.setattr(
        sbom_verifier.shutil,
        "which",
        lambda _: "/usr/bin/syft",
    )

    def fake_run(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="Version: 1.57.1\n",
                stderr="",
            )
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(sbom_verifier.subprocess, "run", fake_run)

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="timed out",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_reports_multiple_version_mismatches(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"][0]["version"] = "9.9.1"
    bom["components"][1]["version"] = "9.9.2"
    _install_fake_syft(monkeypatch, bom)

    result = sbom_verifier.verify_dependency_sbom(lockfile)

    mismatches = result["details"]["validation"]["version_mismatches"]
    assert result["status"] == "fail"
    assert len(mismatches) == 2
    assert [item["package"] for item in mismatches] == [
        "fastapi",
        "sqlalchemy",
    ]


def test_sbom_verifier_rejects_sbom_for_different_lockfile(
    tmp_path, monkeypatch
):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"][-1]["name"] = "/other-requirements.txt"
    bom["metadata"]["component"]["name"] = "other-requirements.txt"
    _install_fake_syft(monkeypatch, bom)

    with pytest.raises(
        sbom_verifier.SBOMVerificationError,
        match="configured lockfile",
    ):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_sbom_verifier_pass_requires_matching_independent_inventory(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    _install_fake_syft(monkeypatch, bom)
    site = tmp_path / "site-packages"
    site.mkdir()
    for name, version in (("fastapi", "0.143.0"), ("sqlalchemy", "2.1.8")):
        metadata = site / f"{name}-{version}.dist-info"
        metadata.mkdir()
        (metadata / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    monkeypatch.setenv("SECURESPHERE_SBOM_SITE_PACKAGES", str(site))
    result = sbom_verifier.verify_dependency_sbom(lockfile)
    assert result["status"] == "pass"
    assert result["details"]["validation"]["independent_inventory_verified"] is True
    extra = site / "extra-1.0.dist-info"
    extra.mkdir()
    (extra / "METADATA").write_text("Metadata-Version: 2.1\nName: extra\nVersion: 1.0\n")
    result = sbom_verifier.verify_dependency_sbom(lockfile)
    assert result["status"] == "fail"
    assert result["details"]["validation"]["installed_inventory"]["unlisted_installed_packages"] == ["extra"]


@pytest.mark.parametrize("change,match", [
    (lambda bom: None, "non-empty SPDX"),
    (lambda bom: [], "unexpected SPDX"),
    (lambda bom: {**bom, "spdxVersion": "SPDX-2.2"}, "header"),
    (lambda bom: {**bom, "dataLicense": "unknown"}, "header"),
    (lambda bom: {**bom, "creationInfo": {}}, "creation"),
    (lambda bom: {**bom, "packages": {}}, "list"),
    (lambda bom: {**bom, "files": []}, "relationship"),
    (lambda bom: {**bom, "relationships": []}, "link"),
])
def test_dual_output_rejects_missing_or_malformed_spdx(tmp_path, monkeypatch, change, match):
    lockfile, bom = _fixture_files(tmp_path)
    _install_fake_syft(monkeypatch, bom, change)
    with pytest.raises(sbom_verifier.SBOMVerificationError, match=match):
        sbom_verifier.verify_dependency_sbom(lockfile)


@pytest.mark.parametrize("kind", ["missing", "unexpected", "version", "source_digest"])
def test_spdx_discrepancies_fail_even_with_matching_cyclonedx(tmp_path, monkeypatch, kind):
    lockfile, bom = _fixture_files(tmp_path)
    def change(spdx):
        if kind == "missing":
            spdx["packages"].pop()
            spdx["relationships"].pop()
        elif kind == "unexpected":
            spdx["packages"].append({"SPDXID": "SPDXRef-extra", "name": "extra", "versionInfo": "1.0"})
            spdx["relationships"].append({"spdxElementId": "SPDXRef-Root", "relationshipType": "CONTAINS",
                                          "relatedSpdxElement": "SPDXRef-extra"})
        elif kind == "version":
            spdx["packages"][1]["versionInfo"] = "0.0"
        else:
            spdx["packages"][0]["checksums"][0]["checksumValue"] = "0" * 64
        return spdx
    _install_fake_syft(monkeypatch, bom, change)
    result = sbom_verifier.verify_dependency_sbom(lockfile)
    assert result["status"] == "fail"
    assert result["findings_count"] == 1
    assert result["details"]["validation"]["formats_verified"] is False
    assert result["details"]["spdx_validation"]["findings_count"] == 1


@pytest.mark.parametrize("kind", ["duplicate_id", "duplicate_package", "bad_checksum", "broken_link"])
def test_spdx_rejects_ambiguous_or_unbound_metadata(tmp_path, monkeypatch, kind):
    lockfile, bom = _fixture_files(tmp_path)
    def change(spdx):
        if kind == "duplicate_id":
            spdx["packages"].append(deepcopy(spdx["packages"][1]))
        elif kind == "duplicate_package":
            duplicate = {**spdx["packages"][1], "SPDXID": "SPDXRef-duplicate"}
            spdx["packages"].append(duplicate)
            spdx["relationships"].append({"spdxElementId": "SPDXRef-Root", "relationshipType": "CONTAINS",
                                          "relatedSpdxElement": "SPDXRef-duplicate"})
        elif kind == "bad_checksum":
            spdx["files"][0]["checksums"] = [{"algorithm": "SHA256", "checksumValue": "not-a-hash"}]
        else:
            spdx["relationships"][-1]["relatedSpdxElement"] = "SPDXRef-not-in-document"
        return spdx
    _install_fake_syft(monkeypatch, bom, change)
    with pytest.raises(sbom_verifier.SBOMVerificationError):
        sbom_verifier.verify_dependency_sbom(lockfile)


def test_native_syft_spdx_example_is_accepted():
    raw = Path(__file__).resolve().parents[2] / "docs/evaluation/raw/phase2/sbom/native-syft-20261208"
    source = raw / "requirements.txt"
    document = json.loads((raw / "sbom.spdx.json").read_text())
    result = sbom_verifier._validate_spdx(document, sbom_verifier._parse_pinned_requirements(source),
                                        hashlib.sha256(source.read_bytes()).hexdigest(), source.name)
    assert result["findings_count"] == 0


def test_duplicate_findings_across_formats_are_counted_once(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"][0]["version"] = "0.0"
    def change(spdx):
        spdx["packages"][1]["versionInfo"] = "0.0"
        return spdx
    _install_fake_syft(monkeypatch, bom, change)
    result = sbom_verifier.verify_dependency_sbom(lockfile)
    assert result["status"] == "fail"
    assert result["findings_count"] == 1
    assert result["details"]["spdx_validation"]["findings_count"] == 1


def test_different_findings_across_formats_are_not_hidden(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    bom["components"][0]["version"] = "0.0"
    def change(spdx):
        spdx["packages"][2]["versionInfo"] = "0.0"
        return spdx
    _install_fake_syft(monkeypatch, bom, change)
    assert sbom_verifier.verify_dependency_sbom(lockfile)["findings_count"] == 2


def test_invalid_spdx_json_fails_closed(tmp_path, monkeypatch):
    lockfile, bom = _fixture_files(tmp_path)
    _install_fake_syft(monkeypatch, bom)
    real_run = sbom_verifier._run_command
    def corrupt_output(command, **kwargs):
        result = real_run(command, **kwargs)
        if command[1] == "scan":
            path = next(argument.split("=", 1)[1] for argument in command if argument.startswith("spdx-json="))
            Path(path).write_bytes(b'{"spdxVersion":')
        return result
    monkeypatch.setattr(sbom_verifier, "_run_command", corrupt_output)
    with pytest.raises(sbom_verifier.SBOMVerificationError, match="invalid SPDX JSON"):
        sbom_verifier.verify_dependency_sbom(lockfile)


@pytest.mark.parametrize("inventory_kind", ["missing", "empty", "duplicate", "invalid", "version_mismatch", "missing_package"])
def test_installed_inventory_cannot_silently_pass(tmp_path, monkeypatch, inventory_kind):
    lockfile, bom = _fixture_files(tmp_path)
    _install_fake_syft(monkeypatch, bom)
    site = tmp_path / "site-packages"
    monkeypatch.setenv("SECURESPHERE_SBOM_SITE_PACKAGES", str(site))
    if inventory_kind == "missing":
        with pytest.raises(sbom_verifier.SBOMVerificationError, match="does not exist"):
            sbom_verifier.verify_dependency_sbom(lockfile)
        return
    site.mkdir()
    entries = [("fastapi", "0.143.0"), ("sqlalchemy", "2.1.8")]
    if inventory_kind == "empty":
        entries = []
    elif inventory_kind == "duplicate":
        entries.append(("FastAPI", "0.143.0"))
    elif inventory_kind == "invalid":
        entries[0] = ("", "0.143.0")
    elif inventory_kind == "version_mismatch":
        entries[0] = ("fastapi", "0.0")
    elif inventory_kind == "missing_package":
        entries.pop()
    for index, (name, version) in enumerate(entries):
        metadata = site / f"entry{index}.dist-info"
        metadata.mkdir()
        (metadata / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    if inventory_kind in {"empty", "duplicate", "invalid"}:
        with pytest.raises(sbom_verifier.SBOMVerificationError):
            sbom_verifier.verify_dependency_sbom(lockfile)
    else:
        result = sbom_verifier.verify_dependency_sbom(lockfile)
        assert result["status"] == "fail"
        assert result["findings_count"] == 1
        assert not result["details"]["validation"]["independent_inventory_verified"]

import json
import subprocess

import pytest

from app.services import dependency_verifier as verifier


def make_package(name, version, vulnerabilities=None, groups=None):
    return {
        "package": {
            "name": name,
            "version": version,
            "ecosystem": "PyPI",
        },
        "vulnerabilities": vulnerabilities or [],
        "groups": groups or [],
    }


def make_report(lockfile, packages):
    return {
        "results": [
            {
                "source": {
                    "path": str(lockfile.resolve()),
                    "type": "lockfile",
                },
                "packages": packages,
            },
            {
                "source": {
                    "path": str(lockfile.resolve()),
                    "type": "unknown",
                },
                "packages": [make_package("unrelated", "1.0.0")],
            },
        ]
    }


def test_clean_scan_returns_pass(tmp_path, monkeypatch):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("fastapi==0.143.0\n")

    report = make_report(
        lockfile,
        [
            make_package("fastapi", "0.143.0"),
            make_package("starlette", "1.7.0"),
        ],
    )

    monkeypatch.setattr(
        verifier.shutil, "which", lambda _: "/usr/bin/osv-scanner"
    )

    def fake_run(command, timeout):
        if "--version" in command:
            return subprocess.CompletedProcess(
                command, 0, "osv-scanner version: 2.7.1\n", ""
            )
        return subprocess.CompletedProcess(
            command, 0, json.dumps(report), ""
        )

    monkeypatch.setattr(verifier, "_run_command", fake_run)

    evidence = verifier.verify_dependency_lockfile(lockfile)

    assert evidence["stage"] == "dependency"
    assert evidence["status"] == "pass"
    assert evidence["findings_count"] == 0
    assert evidence["details"]["packages_scanned"] == 2
    assert evidence["details"]["scanner"]["version"] == (
        "2.7.1"
    )


def test_vulnerability_groups_are_counted_once(tmp_path):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("pytest==8.4.2\n")

    package = make_package(
        "pytest",
        "8.4.2",
        vulnerabilities=[
            {"id": "PYSEC-2026-1845"},
            {"id": "GHSA-6w46-j5rx-g56g"},
        ],
        groups=[
            {"ids": ["PYSEC-2026-1845", "GHSA-6w46-j5rx-g56g"]}
        ],
    )

    scanned, count, findings = verifier._extract_findings(
        make_report(lockfile, [package]), lockfile
    )

    assert scanned == 1
    assert count == 1
    assert findings[0]["package"] == "pytest"
    assert len(findings[0]["advisory_ids"]) == 2


def test_vulnerability_without_groups_is_rejected(tmp_path):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("pytest==8.4.2\n")

    package = make_package(
        "pytest",
        "8.4.2",
        vulnerabilities=[{"id": "PYSEC-2026-1845"}],
    )

    with pytest.raises(verifier.DependencyVerificationError):
        verifier._extract_findings(
            make_report(lockfile, [package]), lockfile
        )


def test_scanner_error_is_not_reported_as_clean(tmp_path, monkeypatch):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("fastapi==0.143.0\n")

    monkeypatch.setattr(
        verifier.shutil, "which", lambda _: "/usr/bin/osv-scanner"
    )
    monkeypatch.setattr(
        verifier,
        "_run_command",
        lambda command, timeout: subprocess.CompletedProcess(
            command, 127, "", "scanner failure"
        ),
    )

    with pytest.raises(verifier.DependencyVerificationError):
        verifier.verify_dependency_lockfile(lockfile)


def test_missing_lockfile_is_rejected(tmp_path):
    with pytest.raises(verifier.DependencyVerificationError):
        verifier.verify_dependency_lockfile(
            tmp_path / "missing-requirements.txt"
        )


def test_vulnerable_scan_returns_fail(tmp_path, monkeypatch):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("pytest==8.4.2\n")

    report = make_report(
        lockfile,
        [
            make_package(
                "pytest",
                "8.4.2",
                vulnerabilities=[{"id": "PYSEC-2026-1845"}],
                groups=[{"ids": ["PYSEC-2026-1845", "GHSA-6w46-j5rx-g56g"]}],
            )
        ],
    )

    monkeypatch.setattr(
        verifier.shutil, "which", lambda _: "/usr/bin/osv-scanner"
    )

    def fake_run(command, timeout):
        if "--version" in command:
            return subprocess.CompletedProcess(
                command, 0, "osv-scanner version: 2.7.1\n", ""
            )
        return subprocess.CompletedProcess(
            command, 1, json.dumps(report), ""
        )

    monkeypatch.setattr(verifier, "_run_command", fake_run)

    evidence = verifier.verify_dependency_lockfile(lockfile)

    assert evidence["status"] == "fail"
    assert evidence["findings_count"] == 1
    assert evidence["details"]["findings"][0]["package"] == "pytest"
    assert evidence["policy_decision"] == "not_evaluated"


def test_dependency_verifier_uses_shared_pipeline_run_id(tmp_path, monkeypatch):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text("fastapi==0.143.0\n")

    report = make_report(
        lockfile,
        [make_package("fastapi", "0.143.0")],
    )

    monkeypatch.setattr(
        verifier.shutil, "which", lambda _: "/usr/bin/osv-scanner"
    )

    def fake_run(command, timeout):
        if "--version" in command:
            return subprocess.CompletedProcess(
                command, 0, "osv-scanner version: 2.7.1\n", ""
            )
        return subprocess.CompletedProcess(
            command, 0, json.dumps(report), ""
        )

    monkeypatch.setattr(verifier, "_run_command", fake_run)

    evidence = verifier.verify_dependency_lockfile(
        lockfile,
        pipeline_run_id="run-shared-001",
    )

    assert evidence["pipeline_run_id"] == "run-shared-001"
    assert evidence["evidence_id"].startswith("dependency-")

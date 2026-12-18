from app.services import source_verifier as verifier
import pytest


@pytest.mark.parametrize("signed_without_verifier", [False, True])
def test_source_verifier_uses_shared_pipeline_run_id(tmp_path, monkeypatch, signed_without_verifier):
    repo = tmp_path / "test-repository"
    repo.mkdir()

    def fake_git(repo_path, *args):
        if args == ("rev-parse", "--show-toplevel"):
            return str(repo)
        if args == ("rev-parse", "HEAD"):
            return "a" * 40
        if args == ("show", "-s", "--format=%an", "HEAD"):
            return "Test Author"
        if args == ("show", "-s", "--format=%s", "HEAD"):
            return "Test commit"
        if args == ("show", "-s", "--format=%cI", "HEAD"):
            return "2026-11-15T12:00:00+00:00"
        if args == ("log", "-1", "--format=%G?", "HEAD"):
            return "N"
        if args == ("status", "--porcelain"):
            return ""
        if args == ("cat-file", "commit", "HEAD"):
            return "tree abc\ngpgsig fake-signature\n\nTest commit" if signed_without_verifier else "tree abc\n\nTest commit"
        raise AssertionError(f"Unexpected Git command: {args}")

    monkeypatch.setattr(verifier, "_run_git", fake_git)
    monkeypatch.setattr(
        verifier,
        "_run_gitleaks",
        lambda _: {
            "tool": "gitleaks",
            "version": "8.30.1",
            "status": "clean",
            "findings_count": 0,
        },
    )

    evidence = verifier.verify_source_repository(
        repo,
        pipeline_run_id="run-shared-001",
    )

    assert evidence["pipeline_run_id"] == "run-shared-001"
    assert evidence["stage"] == "source"
    assert evidence["evidence_id"].startswith("source-")
    if signed_without_verifier:
        assert evidence["status"] == "fail"
        assert evidence["details"]["signature_status"] == "verification_error"

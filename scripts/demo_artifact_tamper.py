#!/usr/bin/env python3
"""Reverify a deliberately altered copy of the latest signed build artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deployment"))
from local_stack import DEFAULT_STATE, daemon_path, read_settings, service_container  # noqa: E402


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def demonstrate(state: Path) -> None:
    read_settings(state)
    run = json.loads((state / "last-run.json").read_text(encoding="utf-8"))
    if run.get("status") != "completed" or run.get("policy_decision") != "allow":
        raise ValueError("A completed allowed run is required")
    build = next((item for item in run.get("evidence", []) if item.get("stage") == "build"), None)
    if not build or build.get("status") != "pass":
        raise ValueError("The latest run has no passing build evidence")
    artifacts = build.get("details", {}).get("artifacts", [])
    if not artifacts or not isinstance(artifacts[0].get("path"), str):
        raise ValueError("The build evidence has no artifact to test")
    relative = PurePosixPath(artifacts[0]["path"])
    if relative.is_absolute() or ".." in relative.parts or "\\" in artifacts[0]["path"]:
        raise ValueError("Build evidence contains an unsafe artifact path")

    artifact_root = state / "artifacts"
    original = (artifact_root / run["pipeline_run_id"]).resolve()
    if not original.is_relative_to(artifact_root.resolve()) or not original.is_dir() or original.is_symlink():
        raise ValueError("The signed release directory is not within this integration's artifact store")
    source_artifact = original.joinpath(*relative.parts)
    if source_artifact.is_symlink() or not source_artifact.is_file():
        raise ValueError("The signed artifact is missing or not a regular file")
    for path in original.rglob("*"):
        if path.is_symlink():
            raise ValueError("The signed release contains a symbolic link")

    temporary = artifact_root / ("tamper-demo-" + secrets.token_hex(8))
    if temporary.exists():
        raise ValueError("Temporary evidence path already exists")
    temporary_resolved = temporary.resolve()
    if not temporary_resolved.is_relative_to(artifact_root.resolve()):
        raise ValueError("Temporary path escaped the integration artifact store")
    shutil.copytree(original, temporary)
    try:
        copy_artifact = temporary.joinpath(*relative.parts)
        before = digest(source_artifact)
        with copy_artifact.open("ab") as stream:
            stream.write(b"\nSECURESPHERE_CONTROLLED_POST_SIGNING_MUTATION\n")
        after = digest(copy_artifact)
        if before == after:
            raise RuntimeError("Controlled mutation did not change the copied artifact")

        expected_run = run["pipeline_run_id"]
        expected_commit = build.get("details", {}).get("commit_hash")
        if not isinstance(expected_commit, str) or len(expected_commit) not in (40, 64):
            raise ValueError("Build evidence has no valid expected commit")
        script = f"""import json
from pathlib import Path
from app.services.signing_verifier import get_signing_config, verify_signed_build
result=verify_signed_build(Path({daemon_path(temporary)!r}), config=get_signing_config().trust,
    expected_run_id={expected_run!r}, expected_commit={expected_commit!r})
print(json.dumps({{'status':result.get('status'),
    'rejection_reason':result.get('details',{{}}).get('rejection_reason')}}))
"""
        runner = service_container("runner")
        checked = subprocess.run(["docker", "exec", "-i", runner["Id"], "python", "-"], input=script,
                                 capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
        if checked.returncode:
            raise RuntimeError("The real signing verifier could not inspect the isolated tampered copy")
        result = json.loads(checked.stdout)
        if result.get("status") != "fail":
            raise RuntimeError("The signing verifier did not reject the altered artifact copy")
        print("PASS | real signing verifier rejected the post-signing artifact mutation")
        print("Verifier reason:", result.get("rejection_reason", "unspecified"))
        print("Original artifact unchanged:", digest(source_artifact) == before)
        print("Scope: disposable copied release; stored passing evidence and original signature were unchanged.")
    finally:
        if temporary.exists() and temporary.resolve().is_relative_to(artifact_root.resolve()):
            shutil.rmtree(temporary)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    try:
        demonstrate(args.state_directory.resolve())
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"Artifact-tamper demonstration refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

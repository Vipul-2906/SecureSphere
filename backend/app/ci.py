"""Run the configured pipeline in a trusted CI/controller process.

The JSON result is written even for failed verdicts; exit status blocks downstream
CI steps. No database URL or API credential is passed into the build container.
"""
import argparse
import json
import os
from pathlib import Path

from app.db.session import get_session_factory
from app.services.pipeline_service import run_verification_pipeline


def main() -> int:
    parser = argparse.ArgumentParser(description="Run SecureSphere verification and optional isolated build")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        with get_session_factory()() as session:
            result = run_verification_pipeline(
                session, source_repo=Path(os.environ["SECURESPHERE_SOURCE_REPO"]),
                dependency_lockfile=Path(os.environ["SECURESPHERE_DEPENDENCY_LOCKFILE"]),
                require_signed_commits=os.environ.get("SECURESPHERE_REQUIRE_SIGNED_COMMITS", "false").lower() in {"true", "1", "yes"},
                scanner_path=os.environ.get("SECURESPHERE_OSV_SCANNER") or None,
                syft_path=os.environ.get("SECURESPHERE_SYFT") or None,
                actor="securesphere-ci",
            )
    except Exception:
        # Do not leak credentials, local paths or raw scanner/build output to CI.
        result = {"status": "failed", "error": "Verification could not complete or persist evidence."}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"SecureSphere pipeline status: {result['status']}")
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

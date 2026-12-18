"""Public-key-only verification of exported Stage 5 artifacts."""
import argparse
import json
from pathlib import Path

from app.services.signing_verifier import SigningVerificationError, get_trust_config, verify_signed_build


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify artifact signatures and bound in-toto provenance")
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--expected-run-id", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.artifact_directory.resolve()):
        parser.error("Verification result output must be outside the artifact directory.")
    try:
        result = verify_signed_build(args.artifact_directory, config=get_trust_config(),
                                     expected_run_id=args.expected_run_id, expected_commit=args.expected_commit)
    except SigningVerificationError:
        result = {"status": "fail", "error": "Artifact verification could not complete with configured trust."}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"SecureSphere artifact verification: {result['status']}")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())

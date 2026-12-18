"""Build/scan a configured signed Python release and enforce its OPA gate."""
import argparse
import json
from pathlib import Path

from app.services.container_verifier import get_container_config, verify_container_release
from app.services.policy_service import get_policy_config, evaluate_gate
from app.services.signing_verifier import get_trust_config


def verify_configured_release(directory: Path, run_id: str, commit: str):
    config, policy = get_container_config(), get_policy_config()
    if config is None or policy is None:
        raise RuntimeError("Container verification and policy gates must be enabled.")
    result = verify_container_release(directory, trust=get_trust_config(), expected_run_id=run_id,
                                      expected_commit=commit, config=config)
    evaluation = evaluate_gate([result["details"]["signature_verification"], result], [],
        required_stages=["signing", "container"], pipeline_run_id=run_id, config=policy)
    return {"evidence": result, "policy_decision": evaluation["decision"], "policy_evaluation": evaluation}


def main():
    parser = argparse.ArgumentParser(description="Package and scan a signed release; enforce the verification gate")
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--expected-run-id", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.artifact_directory.resolve()):
        parser.error("Output must be outside the signed artifact directory.")
    try:
        result = verify_configured_release(args.artifact_directory, args.expected_run_id, args.expected_commit)
    except Exception:
        result = {"policy_decision": "deny", "error": "Final image verification could not complete safely."}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"SecureSphere container gate: {result['policy_decision']}")
    return 0 if result["policy_decision"] == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())

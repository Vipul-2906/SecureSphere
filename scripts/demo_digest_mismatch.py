#!/usr/bin/env python3
"""Submit a read-only admission preflight for a deliberately different digest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deployment"))
from local_stack import DEFAULT_STATE, api_request, read_settings  # noqa: E402


def demonstrate(state: Path) -> None:
    read_settings(state)
    run = json.loads((state / "last-run.json").read_text(encoding="utf-8"))
    deployment = json.loads((state / "deployed.json").read_text(encoding="utf-8"))
    if run.get("status") != "completed" or run.get("policy_decision") != "allow" or deployment.get("run_id") != run.get("pipeline_run_id"):
        raise ValueError("A completed approved run with a matching deployment record is required")
    image = deployment.get("image")
    match = re.fullmatch(r"(.+@sha256:)([a-f0-9]{64})", image or "")
    if not match:
        raise ValueError("Saved deployment does not contain an immutable image digest")
    digest = match.group(2)
    replacement = ("0" if digest[-1] != "0" else "1")
    changed_image = match.group(1) + digest[:-1] + replacement
    result = api_request("/api/v1/deployment/verify", method="POST", body={
        "pipeline_run_id": run["pipeline_run_id"], "image": changed_image,
        "namespace": deployment["namespace"], "dry_run": True,
    }, state=state)
    if result.get("policy_decision") != "deny" or result.get("evidence", {}).get("status") != "fail":
        raise RuntimeError("The changed digest was not denied; do not present this attempt as a successful control")
    reasons = result.get("policy_evaluation", {}).get("reasons", [])
    print("PASS | exact-digest admission denied a changed SHA-256 reference")
    print("Decision:", result["policy_decision"])
    print("Reason codes:", ", ".join(reasons) if reasons else "not returned")
    print("Mode: read-only dry run; no image was asserted to exist and no workload was created.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    try:
        demonstrate(args.state_directory.resolve())
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        print(f"Digest-mismatch demonstration refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Export a completed, real eight-stage local run for the offline REPLAY viewer."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deployment"))
from local_stack import DEFAULT_STATE, api_request, read_settings  # noqa: E402

STAGES = ("source", "dependency", "sbom", "build", "signing", "container", "deployment", "runtime")


def read_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def export(state: Path) -> dict:
    read_settings(state)
    run_result = read_json(state / "last-run.json")
    run_id = run_result.get("pipeline_run_id")
    if not isinstance(run_id, str) or run_result.get("status") != "completed" or run_result.get("policy_decision") != "allow":
        raise ValueError("The latest pipeline run is not a completed policy allow")

    deployed = read_json(state / "deployed.json")
    runtime = read_json(state / "runtime-proof.json")
    if (deployed.get("run_id") != run_id or runtime.get("run_id") != run_id
            or deployed.get("pod_uid") is None or deployed.get("observed_image_id") is None
            or runtime.get("release_trust") != "untrusted"
            or runtime.get("subsequent_admission") != "denied runtime_image_untrusted"):
        raise ValueError("Saved deployment/runtime proof does not describe this run's completed live flow")

    run = api_request(f"/api/v1/reporting/runs/{run_id}", reporting=True, state=state)
    page = api_request(f"/api/v1/reporting/runs/{run_id}/evidence?limit=100", reporting=True, state=state)
    audit = api_request(f"/api/v1/reporting/audit?run_id={run_id}&limit=100", reporting=True, state=state)
    if page.get("next_cursor") or audit.get("next_cursor"):
        raise ValueError("Evidence exceeds the export bound; export a single run with fewer than 100 records")
    evidence = page.get("items")
    if not isinstance(evidence, list):
        raise ValueError("Reporting returned an invalid evidence list")
    by_stage = {stage: [] for stage in STAGES}
    for item in evidence:
        stage = item.get("stage") if isinstance(item, dict) else None
        if stage in by_stage:
            # Whitelist reporting fields; this bundle never includes source finding payloads or credentials.
            by_stage[stage].append({key: item.get(key) for key in (
                "evidence_id", "stage", "status", "tool_name", "findings_count", "summary", "created_at")})
    if any(not by_stage[stage] for stage in STAGES):
        missing = ", ".join(stage for stage in STAGES if not by_stage[stage])
        raise ValueError("Reporting has no persisted evidence for: " + missing)

    events = audit.get("items")
    if not isinstance(events, list):
        raise ValueError("Reporting returned an invalid audit list")
    safe_audit = [{key: item.get(key) for key in ("event_id", "event_type", "created_at")}
                  for item in events if isinstance(item, dict)]
    return {
        "schema_version": 1,
        "mode": "REPLAY",
        "read_only": True,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "notice": "Historical recorded evidence. This file does not report current trust, sensor health, or admission status.",
        "run": {key: run.get(key) for key in ("run_id", "repository", "commit_sha", "status", "created_at", "started_at", "completed_at")},
        "pipeline_policy_decision": run_result.get("policy_decision"),
        "stages": [{"stage": stage, "evidence": by_stage[stage]} for stage in STAGES],
        "deployment": {key: deployed.get(key) for key in ("image", "pod", "pod_uid", "observed_image_id", "namespace", "release_trust")},
        "runtime_proof": {key: runtime.get(key) for key in (
            "release_trust", "runtime_evidence_ids", "subsequent_admission", "runtime_trigger")},
        "audit": safe_audit,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--output", type=Path, default=ROOT / "replay-securesphere.json")
    args = parser.parse_args()
    try:
        bundle = export(args.state_directory.resolve())
        output = args.output.resolve()
        if output.exists():
            raise ValueError("Output already exists; choose a new path so recorded evidence is not overwritten")
        if output.is_relative_to(ROOT / ".git") or output.name in {".env", "settings.json"}:
            raise ValueError("Choose a normal JSON output path")
        output.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"REPLAY evidence exported to {output}")
        print("This file contains whitelisted historical reporting fields and grants no live authority.")
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"Replay export refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

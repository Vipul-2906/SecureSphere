#!/usr/bin/env python3
"""Safely demonstrate the integration database rejecting a finalized-row UPDATE."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deployment"))
from local_stack import DEFAULT_STATE, read_settings, service_container  # noqa: E402


def psql(container_id: str, sql: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", "exec", "-i", container_id, "psql", "-U", "postgres", "-d",
                           "securesphere", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)


def demonstrate(state: Path) -> None:
    read_settings(state)
    db = service_container("db")
    if not db.get("State", {}).get("Running"):
        raise RuntimeError("The owned integration database is not running")
    trigger = psql(db["Id"], "SELECT count(*) FROM pg_trigger WHERE tgrelid='policy_decisions'::regclass "
                              "AND tgname='trg_policy_decisions_guard' AND NOT tgisinternal;")
    if trigger.returncode or trigger.stdout.strip() != "1":
        raise RuntimeError("The expected policy immutability trigger is not installed")
    selected = psql(db["Id"], "SELECT id::text FROM policy_decisions WHERE finalized_at IS NOT NULL "
                               "ORDER BY created_at DESC LIMIT 1;")
    identifier = selected.stdout.strip()
    if selected.returncode or not re.fullmatch(r"[0-9a-f-]{36}", identifier):
        raise RuntimeError("No finalized integration decision is available for the demonstration")

    # The explicit transaction is rolled back either way. Success is an error: it means the guard failed.
    attempt = psql(db["Id"], "BEGIN; UPDATE policy_decisions SET rationale=rationale || ' [demo mutation attempt]' "
                              f"WHERE id='{identifier}'; ROLLBACK;")
    if attempt.returncode == 0 or "Finalized policy decisions are immutable" not in attempt.stderr:
        raise RuntimeError("The UPDATE was not rejected by the expected database trigger; investigate before presenting")
    print("PASS | integration-owned PostgreSQL rejected UPDATE of finalized policy decision")
    print("PASS | attempt ran in an explicit transaction; the connection rolled back after trigger rejection")
    print("The existing securesphere project and its database were not selected.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-directory", type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    try:
        demonstrate(args.state_directory.resolve())
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Immutability demonstration refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Create a clean local fixture with a separate non-live secret commit."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "evaluation" / "fixtures" / "common"
DEFAULT_DESTINATION = ROOT.parent / ".securesphere-demo-app"


def git(destination: Path, *args: str) -> str:
    result = subprocess.run(["git", "-c", "safe.directory=" + str(destination), "-C", str(destination), *args], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Git fixture setup failed")
    return result.stdout.strip()


def prepare(destination: Path) -> tuple[str, str]:
    destination = destination.resolve()
    commit_file = destination.with_name(destination.name + "-seeded-commit.txt")
    if destination.exists():
        raise ValueError("Destination already exists; choose a new empty demo directory. Nothing was overwritten.")
    if commit_file.exists():
        raise ValueError("Seed commit output already exists; choose a new demo directory. Nothing was overwritten.")
    if not COMMON.is_dir():
        raise ValueError("The controlled application fixture is missing.")
    destination.mkdir(parents=True)
    for source in COMMON.rglob("*"):
        if source.is_symlink():
            raise ValueError("Fixture templates must not contain symbolic links.")
        if source.is_dir():
            (destination / source.relative_to(COMMON)).mkdir(parents=True, exist_ok=True)
        elif source.is_file() and "__pycache__" not in source.parts and source.suffix != ".pyc":
            target = destination / source.relative_to(COMMON)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
    locked_requirements = destination / "backend" / "requirements.txt"
    locked_requirements.parent.mkdir(parents=True, exist_ok=True)
    locked_requirements.write_bytes((ROOT / "backend" / "requirements.txt").read_bytes())
    project_file = destination / "pyproject.toml"
    project_text = project_file.read_text(encoding="utf-8")
    old_dynamic = 'dependencies = {file = ["requirements.txt"]}'
    if old_dynamic not in project_text:
        raise ValueError("Controlled fixture dependency declaration changed; refusing to guess")
    old_packages = 'include = ["evaluation_fixture*"]'
    if old_packages not in project_text:
        raise ValueError("Controlled fixture package declaration changed; refusing to guess")
    project_text = project_text.replace(old_dynamic,
        'dependencies = {file = ["backend/requirements.txt"]}')
    project_text = project_text.replace(old_packages,
        'include = ["app*", "evaluation_fixture*"]')
    project_file.write_bytes(project_text.encode("utf-8"))
    demo_app = destination / "app"
    demo_app.mkdir()
    (demo_app / "__init__.py").write_bytes(b"")
    (demo_app / "main.py").write_bytes(
        b"from fastapi import FastAPI\n\n"
        b"app = FastAPI(title='SecureSphere controlled demo app')\n\n"
        b"@app.get('/health')\n"
        b"def health():\n"
        b"    return {'status': 'ok', 'service': 'controlled-demo-app'}\n")
    git(destination, "init", "--initial-branch=main")
    git(destination, "config", "core.autocrlf", "false")
    git(destination, "config", "user.name", "SecureSphere Demo Fixture")
    git(destination, "config", "user.email", "demo-fixture@invalid.invalid")
    git(destination, "add", "--all")
    git(destination, "commit", "-m", "Controlled clean demo fixture")
    clean_commit = git(destination, "rev-parse", "HEAD")
    git(destination, "branch", "demo-clean", clean_commit)

    # Match the deterministic non-live format used by the isolated evaluation fixture.
    dummy = "gh" + "p_" + hashlib.sha256(
        b"SecureSphere synthetic evaluation credential, not live").hexdigest()[:36]
    (destination / "seeded-secret.env").write_bytes(("DEMO_ACCESS_TOKEN=" + dummy + "\n").encode("utf-8"))
    git(destination, "add", "seeded-secret.env")
    git(destination, "commit", "-m", "Demo only: add non-live seeded secret")
    secret_commit = git(destination, "rev-parse", "HEAD")
    # Keep the seeded commit available by hash, but unreachable from every named
    # branch while the clean fixture is selected. This lets a clean scan use
    # the clean commit history; the viva can deliberately detach to the hash.
    git(destination, "reset", "--hard", clean_commit)
    (destination / "seeded-secret.env").unlink(missing_ok=True)
    git(destination, "switch", "demo-clean")
    if git(destination, "status", "--porcelain"):
        raise RuntimeError("Clean demo branch unexpectedly has working-tree changes")
    commit_file.write_text(secret_commit + "\n", encoding="ascii")
    return clean_commit, secret_commit


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DEFAULT_DESTINATION)
    args = parser.parse_args()
    try:
        clean, seeded = prepare(args.directory)
        print(f"Demo repository created at {args.directory.resolve()}")
        print(f"Clean commit: {clean}")
        print(f"Seeded-secret commit: {seeded}")
        print(f"Seeded commit hash file: {args.directory.resolve().with_name(args.directory.name + '-seeded-commit.txt')}")
        print("Current branch: demo-clean; seeded commit is unreferenced and can be checked out by its hash.")
        print("The token is synthetic and never printed.")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Demo repository setup refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Stage 4: execute an approved build profile in a disposable Docker sandbox.

The controller needs a trusted local Docker daemon. The build never receives
that socket, database credentials, the Git directory, or host environment.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import queue
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid


class BuildVerificationError(RuntimeError):
    """Build configuration, execution or artifact validation failed."""


@dataclass(frozen=True)
class BuildConfig:
    image: str
    artifact_root: Path
    command: tuple[str, ...] = ("python", "-m", "build", "--wheel", "--no-isolation", "--outdir", "/out")
    timeout_seconds: int = 300
    max_artifact_bytes: int = 128 * 1024 * 1024

    def __post_init__(self):
        if not re.fullmatch(r"(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[a-f0-9]{64}", self.image):
            raise BuildVerificationError("Build image must be pinned by SHA-256 digest or local image ID.")
        if not self.artifact_root.is_absolute():
            raise BuildVerificationError("Build artifact storage must be an absolute path.")
        if not self.command or not all(isinstance(arg, str) and arg and '\x00' not in arg for arg in self.command):
            raise BuildVerificationError("Build command must be a non-empty JSON array of arguments.")
        if not 1 <= self.timeout_seconds <= 1800 or not 1 <= self.max_artifact_bytes <= 128 * 1024 * 1024:
            raise BuildVerificationError("Build limits are outside the supported range.")


def get_build_config() -> BuildConfig | None:
    """Only trusted server/runner configuration can enable and define builds."""
    enabled = os.environ.get("SECURESPHERE_BUILD_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise BuildVerificationError("SECURESPHERE_BUILD_ENABLED must be true or false.")
    if enabled == "false":
        return None
    try:
        command = json.loads(os.environ.get("SECURESPHERE_BUILD_COMMAND", json.dumps(BuildConfig.command)))
        if not isinstance(command, list):
            raise ValueError("not an argument array")
        return BuildConfig(
            image=os.environ.get("SECURESPHERE_BUILD_IMAGE", ""),
            artifact_root=Path(os.environ.get("SECURESPHERE_ARTIFACT_ROOT", "")),
            command=tuple(command),
            timeout_seconds=int(os.environ.get("SECURESPHERE_BUILD_TIMEOUT", "300")),
        )
    except (ValueError, TypeError) as exc:
        raise BuildVerificationError("Invalid secure build configuration.") from exc


def _capture_stream(command: list[str], output: Path, timeout: int, limit: int) -> int:
    """Bound binary output and wall time without buffering untrusted build logs."""
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise BuildVerificationError("A required build tool could not be started.") from exc
    chunks = queue.Queue(maxsize=4)
    cancelled = threading.Event()
    def read():
        try:
            while not cancelled.is_set():
                chunk = process.stdout.read(65536)
                while not cancelled.is_set():
                    try:
                        chunks.put(chunk, timeout=0.1)
                        break
                    except queue.Full:
                        continue
                if not chunk:
                    break
        except (OSError, ValueError):
            pass
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    total = 0
    try:
        with output.open("wb") as stream:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise BuildVerificationError("Build operation exceeded its time limit.")
                try:
                    chunk = chunks.get(timeout=min(remaining, 0.2))
                except queue.Empty:
                    continue
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise BuildVerificationError("Build output exceeded its size limit.")
                stream.write(chunk)
        try:
            return process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise BuildVerificationError("Build operation exceeded its time limit.") from exc
    finally:
        cancelled.set()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        reader.join(timeout=2)
        process.stdout.close()


def _extract_regular_archive(archive: Path, destination: Path, limit: int) -> list[dict]:
    """Never trust tar paths, link types, size claims, or duplicate entries."""
    inventory = []
    total = 0
    seen = set()
    try:
        with tarfile.open(archive, mode="r:") as bundle:
            for index, member in enumerate(bundle):
                if index >= 10000:
                    raise BuildVerificationError("Archive contains too many entries.")
                path = PurePosixPath(member.name)
                if path.is_absolute() or not path.parts or any(p in {"..", ".git"} for p in path.parts) or '\\' in member.name or ':' in member.name:
                    raise BuildVerificationError("Archive contains an unsafe path.")
                name = path.as_posix()
                if name in seen:
                    raise BuildVerificationError("Archive contains duplicate paths.")
                seen.add(name)
                if member.isdir():
                    continue
                if not member.isfile() or member.size < 0:
                    raise BuildVerificationError("Archive must contain only regular files and directories.")
                total += member.size
                if total > limit:
                    raise BuildVerificationError("Archive exceeds the allowed unpacked size.")
                target = destination.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                with bundle.extractfile(member) as source, target.open("xb") as output:
                    while chunk := source.read(65536):
                        digest.update(chunk)
                        output.write(chunk)
                target.chmod(0o755 if member.mode & 0o111 else 0o644)
                inventory.append({"path": name, "size_bytes": member.size, "sha256": digest.hexdigest()})
    except (tarfile.TarError, OSError, ValueError) as exc:
        raise BuildVerificationError("Build archive could not be safely read.") from exc
    if not inventory:
        raise BuildVerificationError("Build archive contains no files.")
    return sorted(inventory, key=lambda item: item["path"])


# Build output is deliberately discarded. Only a bounded artifact archive is
# returned to the controller; repository code never runs in its Python process.
_BUILD_SCRIPT = r'''
import json, os, pathlib, shutil, subprocess, sys, tarfile
shutil.copytree('/src', '/work/source', symlinks=True)
os.chdir('/work/source')
result = subprocess.run(json.loads(sys.argv[1]), stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if result.returncode:
    sys.exit(10)
files = sorted(pathlib.Path('/out').rglob('*'))
if not files or len(files) > 10000:
    sys.exit(11)
with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as archive:
    for path in files:
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            sys.exit(12)
        if path.is_file():
            archive.add(path, arcname=str(path.relative_to('/out')), recursive=False)
'''


def verify_secure_build(source_repo: Path, *, commit_hash: str, pipeline_run_id: str,
                        config: BuildConfig, input_identity: dict, sbom_sha256: str) -> dict:
    """Build only an exact commit; return hashed artifacts and execution evidence."""
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit_hash):
        raise BuildVerificationError("Invalid build commit identity.")
    if not re.fullmatch(r"run-[a-f0-9]{12}", pipeline_run_id):
        raise BuildVerificationError("Invalid build run identity.")
    if not re.fullmatch(r"[a-f0-9]{64}", sbom_sha256):
        raise BuildVerificationError("Build requires an SBOM digest.")
    docker = shutil.which("docker")
    if not docker:
        raise BuildVerificationError("Docker CLI is required on the trusted build controller.")
    root = config.artifact_root.resolve()
    repo = source_repo.resolve()
    if root.is_relative_to(repo):
        raise BuildVerificationError("Artifact storage must be outside the source checkout.")
    root.mkdir(parents=True, exist_ok=True)
    name = f"securesphere-build-{uuid.uuid4().hex}"
    started = datetime.now(timezone.utc)
    profile = {"image": config.image, "command": list(config.command), "timeout_seconds": config.timeout_seconds,
               "max_artifact_bytes": config.max_artifact_bytes, "sandbox_version": "1"}
    profile_digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    with tempfile.TemporaryDirectory(prefix=".build-", dir=root) as temporary:
        work = Path(temporary)
        source_archive = work / 'source.tar'
        source = work / 'source'
        source.mkdir()
        # Submodules are not silently omitted from the build's source identity.
        tree = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", commit_hash], capture_output=True, timeout=20, check=False)
        if tree.returncode or any(line.startswith(b"160000 ") for line in tree.stdout.splitlines()):
            raise BuildVerificationError("Build source is unreadable or contains unsupported submodules.")
        code = _capture_stream(["git", "-C", str(repo), "archive", "--format=tar", commit_hash], source_archive, 30, 256 * 1024 * 1024)
        if code:
            raise BuildVerificationError("The committed source snapshot could not be created.")
        _extract_regular_archive(source_archive, source, 256 * 1024 * 1024)
        for relative, expected_digest in input_identity.get("requirements_sha256", {}).items():
            snapshot_file = source / relative
            if not snapshot_file.is_file() or hashlib.sha256(snapshot_file.read_bytes()).hexdigest() != expected_digest:
                raise BuildVerificationError("Build snapshot does not match the verified requirement bytes.")
        snapshot_digest = hashlib.sha256(source_archive.read_bytes()).hexdigest()
        # Docker requires every parent directory to be traversable for uid 10001.
        work.chmod(0o755)
        source.chmod(0o755)
        command = [docker, "run", "--name", name, "--pull=never", "--network=none", "--read-only",
                   "--user", "10001:10001", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                   "--pids-limit=128", "--memory=512m", "--memory-swap=512m", "--cpus=1",
                   "--log-driver=none", "--tmpfs", "/work:rw,nosuid,nodev,size=256m,mode=1777",
                   "--tmpfs", "/out:rw,noexec,nosuid,nodev,size=128m,mode=1777",
                   "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                   "--mount", f"type=bind,source={source},target=/src,readonly",
                   "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
                   "--entrypoint", "python", config.image, "-I", "-c", _BUILD_SCRIPT, json.dumps(config.command)]
        archive = work / "artifacts.tar"
        try:
            code = _capture_stream(command, archive, config.timeout_seconds, config.max_artifact_bytes + 10 * 1024 * 1024)
            if code:
                raise BuildVerificationError("Isolated build failed; no artifacts were accepted.")
        finally:
            # Killing the Docker client alone does not stop a timed-out container.
            cleanup = subprocess.run([docker, "rm", "-f", name], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, timeout=30, check=False)
            if cleanup.returncode:
                raise BuildVerificationError("Build container cleanup failed; operator cleanup is required.")
        artifacts = work / "artifacts"
        artifacts.mkdir()
        inventory = _extract_regular_archive(archive, artifacts, config.max_artifact_bytes)
        destination = root / pipeline_run_id
        if destination.exists():
            raise BuildVerificationError("Build artifact location already exists.")
        artifacts.rename(destination)
    workflow = None
    if os.environ.get("GITHUB_ACTIONS") == "true":
        workflow = {key: os.environ.get(variable, "") for key, variable in {
            "repository": "GITHUB_REPOSITORY", "workflow_ref": "GITHUB_WORKFLOW_REF",
            "workflow_sha": "GITHUB_WORKFLOW_SHA", "run_id": "GITHUB_RUN_ID",
            "run_attempt": "GITHUB_RUN_ATTEMPT", "event": "GITHUB_EVENT_NAME",
        }.items()}
    return {
        "evidence_id": f"build-{uuid.uuid4().hex[:12]}", "pipeline_run_id": pipeline_run_id,
        "stage": "build", "status": "pass", "tool_name": "docker-isolated-build",
        "findings_count": 0, "summary": f"Built {len(inventory)} artifact(s) from commit {commit_hash[:12]} in an isolated container.",
        "policy_decision": "not_evaluated", "checked_at": datetime.now(timezone.utc).isoformat(),
        "details": {"commit_hash": commit_hash, "input_identity": input_identity, "sbom_sha256": sbom_sha256,
                    "source_archive_sha256": snapshot_digest, "build_profile": profile,
                    "build_profile_sha256": profile_digest, "started_at": started.isoformat(),
                    "workflow": workflow, "workflow_identity_verified": False,
                    "artifact_directory": pipeline_run_id, "artifacts": inventory,
                    "isolation": {"network": "none", "user": "10001:10001", "read_only_root": True,
                                  "capabilities": [], "no_new_privileges": True},
                    "signature_status": "not_signed"},
    }

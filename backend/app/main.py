import os
import secrets
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from app.reporting import router as reporting_router, metrics_router

from app.db.dependencies import get_db_session
from app.services.dependency_verifier import (
    DependencyVerificationError,
    verify_dependency_lockfile,
)
from app.services.pipeline_service import (
    PipelineExecutionError,
    run_verification_pipeline,
)
from app.services.source_verifier import (
    SourceVerificationError,
    verify_source_repository,
)
from app.services.signing_verifier import (
    SigningVerificationError,
    get_trust_config,
    verify_signed_build,
)
from app.container_cli import verify_configured_release
from app.services.deployment_verifier import (get_deployment_config, configured_policy, verify_deployment)


Stage = Literal[
    "source",
    "dependency",
    "sbom",
    "build",
    "signing",
    "container",
    "deployment",
    "runtime",
]

CheckStatus = Literal["pass", "warn", "fail"]

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(key: str | None = Depends(_api_key_header)):
    expected = os.environ.get("SECURESPHERE_API_KEY", "")
    if not expected:
        raise HTTPException(503, "API authentication is not configured.")
    if key is None or not secrets.compare_digest(key.encode(), expected.encode()):
        raise HTTPException(401, "Invalid or missing API key.")


class EvidenceSubmission(BaseModel):
    """Initial schema for evidence submitted by a pipeline stage."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(
        min_length=3,
        max_length=100,
        pattern=r"^[A-Za-z0-9._:-]+$",
    )
    pipeline_run_id: str = Field(
        min_length=3,
        max_length=100,
        pattern=r"^[A-Za-z0-9._:-]+$",
    )
    stage: Stage
    status: CheckStatus
    tool_name: str = Field(min_length=2, max_length=100)
    findings_count: int = Field(ge=0, le=1_000_000)
    summary: str = Field(min_length=1, max_length=500)


app = FastAPI(
    title="SecureSphere API",
    description=(
        "Assess an accessible GitHub repository URL at one commit using the durable "
        "repository assessment API. Checks cover redacted secrets, known dependency "
        "vulnerabilities, source inventory, supported configuration and targeted code "
        "patterns without executing repository code. Repository assessments do not "
        "authorize deployment. The separate trusted release profile provides "
        "evidence validation, configured source and "
        "dependency verification, isolated builds, artifact signatures/provenance, "
        "final-image scanning, OPA verification gates and persisted evidence. "
        "Exact-image admission and correlated Falco runtime trust withdrawal are available when configured."
    ),
    version="1.0.0",
)


@app.get("/health")
def health():
    """Return a basic API health response."""
    return {
        "service": "SecureSphere API",
        "status": "ok",
        "version": "1.0.0",
    }


@app.middleware('http')
async def reporting_headers(request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(('/api/v1/reporting', '/api/v1/assessments', '/dashboard', '/scan')) or request.url.path == '/metrics':
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Content-Security-Policy'] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    return response


app.include_router(reporting_router)
app.include_router(metrics_router)
from app.assessments import create_router as create_assessment_router
app.include_router(create_assessment_router(require_api_key))

@app.get('/',include_in_schema=False)
def home():
    return RedirectResponse('/scan/')

@app.get('/scan',include_in_schema=False)
def scan_redirect():
    return RedirectResponse('/scan/')

app.mount('/scan', StaticFiles(directory=Path(__file__).parent / 'dashboard', html=True, check_dir=False), name='scan')


@app.get('/dashboard', include_in_schema=False)
def dashboard_redirect():
    return RedirectResponse('/dashboard/')


app.mount('/dashboard', StaticFiles(directory=Path(__file__).parent / 'dashboard', html=True, check_dir=False), name='dashboard')


@app.post("/api/v1/evidence/validate", dependencies=[Depends(require_api_key)])
def validate_evidence(evidence: EvidenceSubmission):
    """
    Validate the structure of an evidence submission.

    This endpoint does not verify scanner authenticity, cryptographic
    signatures, artifact integrity, or release policies.
    """
    return {
        "accepted": True,
        "evidence_id": evidence.evidence_id,
        "pipeline_run_id": evidence.pipeline_run_id,
        "stage": evidence.stage,
        "schema_validation": "passed",
        "policy_decision": "not_evaluated",
        "message": (
            "The evidence structure is valid. Cryptographic verification, "
            "evidence persistence, and release policy evaluation are "
            "not implemented by this validation endpoint."
        ),
    }


@app.post("/api/v1/source/verify", dependencies=[Depends(require_api_key)])
def verify_source():
    """
    Verify the locally configured Git repository.

    The repository path is server configuration, never request input.
    """
    configured_repo = os.environ.get(
        "SECURESPHERE_SOURCE_REPO", ""
    ).strip()

    if not configured_repo:
        raise HTTPException(
            status_code=503,
            detail=(
                "Source verification is not configured. "
                "Set SECURESPHERE_SOURCE_REPO before starting the API."
            ),
        )

    require_signed = os.environ.get(
        "SECURESPHERE_REQUIRE_SIGNED_COMMITS", "false"
    ).lower() in {"1", "true", "yes"}

    try:
        return verify_source_repository(
            Path(configured_repo),
            require_signed_commits=require_signed,
        )
    except SourceVerificationError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc


@app.post("/api/v1/dependency/verify", dependencies=[Depends(require_api_key)])
def verify_dependencies():
    """
    Scan the server-configured dependency lockfile with OSV-Scanner.

    The lockfile and scanner executable are configured by the server.
    """
    configured_lockfile = os.environ.get(
        "SECURESPHERE_DEPENDENCY_LOCKFILE", ""
    ).strip()

    if not configured_lockfile:
        raise HTTPException(
            status_code=503,
            detail=(
                "Dependency verification is not configured. "
                "Set SECURESPHERE_DEPENDENCY_LOCKFILE before starting the API."
            ),
        )

    scanner_path = os.environ.get(
        "SECURESPHERE_OSV_SCANNER", ""
    ).strip() or None

    try:
        return verify_dependency_lockfile(
            Path(configured_lockfile),
            scanner_path=scanner_path,
        )
    except DependencyVerificationError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc


@app.post("/api/v1/pipeline/verify", dependencies=[Depends(require_api_key)])
def verify_pipeline(session: Session = Depends(get_db_session)):
    """
    Run verification, optional secure build/signing and persist evidence.

    Filesystem paths and scanner executable are server configuration only.
    Scanner failures are returned as a persisted pipeline result with
    status 'failed'. Database persistence failures return HTTP 503.
    """
    if os.environ.get('SECURESPHERE_DELIVERY_PROFILE')=='assessment':
        raise HTTPException(409,'This profile assesses GitHub repositories. Enable the full delivery profile for build verification.')
    from app.services.runner_client import configured_runner, verify_with_runner, RunnerBusy, RunnerUnavailable
    if configured_runner():
        try:
            return verify_with_runner()
        except RunnerBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        except RunnerUnavailable as exc:
            raise HTTPException(503, str(exc)) from exc
    configured_repo = os.environ.get(
        "SECURESPHERE_SOURCE_REPO", ""
    ).strip()
    configured_lockfile = os.environ.get(
        "SECURESPHERE_DEPENDENCY_LOCKFILE", ""
    ).strip()

    missing_configuration = []

    if not configured_repo:
        missing_configuration.append("SECURESPHERE_SOURCE_REPO")

    if not configured_lockfile:
        missing_configuration.append("SECURESPHERE_DEPENDENCY_LOCKFILE")

    if missing_configuration:
        raise HTTPException(
            status_code=503,
            detail=(
                "Pipeline verification is not configured. Set: "
                + ", ".join(missing_configuration)
            ),
        )

    require_signed = os.environ.get(
        "SECURESPHERE_REQUIRE_SIGNED_COMMITS", "false"
    ).lower() in {"1", "true", "yes"}

    scanner_path = os.environ.get(
        "SECURESPHERE_OSV_SCANNER", ""
    ).strip() or None
    syft_path = os.environ.get(
        "SECURESPHERE_SYFT", ""
    ).strip() or None

    try:
        return run_verification_pipeline(
            session,
            source_repo=Path(configured_repo),
            dependency_lockfile=Path(configured_lockfile),
            require_signed_commits=require_signed,
            scanner_path=scanner_path,
            syft_path=syft_path,
        )
    except PipelineExecutionError as exc:
        raise HTTPException(
            status_code=503,
            detail="Pipeline verification could not complete safely or persist evidence.",
        ) from exc


@app.post("/api/v1/signing/verify", dependencies=[Depends(require_api_key)])
def verify_artifact_signatures():
    """Verify a server-configured release against trusted keys and expected build identity."""
    directory = os.environ.get("SECURESPHERE_SIGNED_ARTIFACT_DIR", "")
    run_id = os.environ.get("SECURESPHERE_EXPECTED_BUILD_RUN", "")
    commit = os.environ.get("SECURESPHERE_EXPECTED_BUILD_COMMIT", "")
    if not directory or not Path(directory).is_absolute() or not run_id or not commit:
        raise HTTPException(503, "Signed artifact directory and expected build identity are not configured.")
    try:
        return verify_signed_build(Path(directory), config=get_trust_config(),
                                   expected_run_id=run_id, expected_commit=commit)
    except SigningVerificationError as exc:
        raise HTTPException(503, "Artifact verification could not complete with configured trust.") from exc


@app.post("/api/v1/container/verify", dependencies=[Depends(require_api_key)])
def verify_container():
    """Package/scan the server-configured signed release on a trusted Docker controller."""
    directory = os.environ.get("SECURESPHERE_SIGNED_ARTIFACT_DIR", "")
    run_id = os.environ.get("SECURESPHERE_EXPECTED_BUILD_RUN", "")
    commit = os.environ.get("SECURESPHERE_EXPECTED_BUILD_COMMIT", "")
    if not directory or not Path(directory).is_absolute() or not run_id or not commit:
        raise HTTPException(503, "Signed artifact directory and expected build identity are not configured.")
    try:
        return verify_configured_release(Path(directory), run_id, commit)
    except Exception as exc:
        raise HTTPException(503, "Final image verification could not complete safely.") from exc


class DeploymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pipeline_run_id: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9._:-]+$")
    image: str = Field(min_length=3, max_length=512)
    namespace: str = Field(min_length=1, max_length=63, pattern=r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
    dry_run: bool = False


@app.post("/api/v1/deployment/verify", dependencies=[Depends(require_api_key)])
def verify_deployment_request(request: DeploymentRequest, session: Session = Depends(get_db_session)):
    """Preflight exact-image admission; never creates a Kubernetes workload."""
    try:
        return verify_deployment(session, run_id=request.pipeline_run_id, image=request.image,
            namespace=request.namespace, dry_run=request.dry_run,
            config=get_deployment_config(), policy=configured_policy())
    except Exception as exc:
        raise HTTPException(503, "Deployment verification could not complete or persist safely.") from exc


@app.get("/api/v1/runtime/trust", dependencies=[Depends(require_api_key)])
def runtime_trust(image: str = Query(min_length=3, max_length=512), session: Session = Depends(get_db_session)):
    """No revocation is not an approval or proof that sensors are healthy."""
    from app.services.runtime_verifier import image_is_revoked
    from app.services.deployment_verifier import image_digest
    digest = image_digest(image)
    if digest is None:
        raise HTTPException(422, "An immutable registry image reference is required.")
    try:
        return {"image_digest": digest, "release_trust": "untrusted" if image_is_revoked(session, digest) else "not_revoked",
                "admission_required": True, "sensor_coverage": "not_assessed"}
    except Exception as exc:
        raise HTTPException(503, "Runtime trust could not be read.") from exc

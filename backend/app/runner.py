"""Dedicated trusted build controller; expose only through runner_server mTLS."""
import os
from pathlib import Path
import re
import secrets
from threading import BoundedSemaphore, Event
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.db.session import get_session_factory
from app.services.pipeline_service import run_verification_pipeline

@asynccontextmanager
async def lifespan(app):
    worker=None
    if os.environ.get('SECURESPHERE_ASSESSMENTS_ENABLED')=='true':
        from app.assessment_worker import start_assessment_worker
        worker=start_assessment_worker(_slot,_active)
    app.state.assessment_worker=worker
    try:yield
    finally:
        if worker:worker.close()
        app.state.assessment_worker=None

app = FastAPI(title='SecureSphere trusted runner', docs_url=None, redoc_url=None, openapi_url=None,lifespan=lifespan)
_bearer = HTTPBearer(auto_error=False)
_slot = BoundedSemaphore(1)
_active = Event()


def runner_token():
    path = Path(os.environ.get('SECURESPHERE_RUNNER_TOKEN_FILE', ''))
    if not path.is_absolute():
        raise ValueError('An absolute runner token file is required')
    with path.open('r', encoding='ascii') as source:
        value = source.read(258).strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', value):
        raise ValueError('Invalid runner token')
    return value


def authenticate(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
    try:
        expected = runner_token()
    except (ValueError, OSError, UnicodeError):
        raise HTTPException(503, 'Runner authentication is unavailable.') from None
    if credentials is None or not secrets.compare_digest(credentials.credentials.encode(), expected.encode()):
        raise HTTPException(401, 'Invalid runner credential.')


@app.get('/health')
def health():
    worker=getattr(app.state,'assessment_worker',None)
    return {'status': 'ok', 'service': 'trusted-runner', 'verification_stages': 0 if os.environ.get('SECURESPHERE_DELIVERY_PROFILE')=='assessment' else 6, 'busy': _active.is_set(),
        'assessment_worker':'disabled' if worker is None else 'ready' if worker.ready.is_set() else 'starting'}


def execute_pipeline():
    for name in ('BUILD', 'SIGNING', 'CONTAINER', 'POLICY'):
        if os.environ.get(f'SECURESPHERE_{name}_ENABLED') != 'true':
            raise ValueError('The full runner requires all six verification stages and gates')
    with get_session_factory()() as session:
        return run_verification_pipeline(session,
            source_repo=Path(os.environ['SECURESPHERE_SOURCE_REPO']),
            dependency_lockfile=Path(os.environ['SECURESPHERE_DEPENDENCY_LOCKFILE']),
            require_signed_commits=os.environ.get('SECURESPHERE_REQUIRE_SIGNED_COMMITS', 'false') == 'true',
            scanner_path=os.environ.get('SECURESPHERE_OSV_SCANNER') or None,
            syft_path=os.environ.get('SECURESPHERE_SYFT') or None, actor='securesphere-trusted-runner')


@app.post('/verify', dependencies=[Depends(authenticate)])
def verify():
    # FastAPI parses no body. The async middleware rejects any supplied bytes.
    if not _slot.acquire(blocking=False):
        raise HTTPException(409, 'A verification is already running. Inspect the dashboard before retrying.')
    _active.set()
    try:
        return execute_pipeline()
    except Exception:
        raise HTTPException(503, 'Runner verification could not complete or persist safely.') from None
    finally:
        _active.clear()
        _slot.release()


@app.middleware('http')
async def fixed_request(request: Request, call_next):
    from fastapi.responses import JSONResponse
    if request.method == 'POST':
        # No caller-controlled paths, profiles, images, flags or source refs.
        if request.headers.get('transfer-encoding') or request.headers.get('content-length', '0') != '0':
            return JSONResponse({'detail': 'Runner requests must have an empty body.'}, status_code=422)
        async for chunk in request.stream():
            if chunk:
                return JSONResponse({'detail': 'Runner requests must have an empty body.'}, status_code=422)
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    return response

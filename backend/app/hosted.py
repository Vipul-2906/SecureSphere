"""Public-facing repository assessment app. Release and cluster routes live elsewhere."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
import hashlib
from pathlib import Path
import re
import uuid

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import defer

from app.assessments import AssessmentRequest, TERMINAL, canonical_report, serialize
from app.db.hosted import HostedAssessment, HostedMember, HostedOrganization, HostedWorker
from app.db.session import get_session_factory
from app.hosted_jobs import MAX_REPORT_BYTES, WORKER_FRESHNESS, claim, finish, utc, valid_result
from app.hosted_settings import HostedSettings
from app.reporting import _page
from app.services.github_assessment import validate_github_target


ACTIVE = ('queued', 'running')
PREFIX = '/api/v1/assessments'
UI = Path(__file__).parent / 'dashboard'
DEMO_REPORT = Path(__file__).parent / 'demo' / 'sample-assessment.json'
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


class WorkerClaim(BaseModel):
    model_config = ConfigDict(extra='forbid')
    worker: str = Field(pattern=r'^[A-Za-z0-9_.-]{1,64}$')


class WorkerResult(BaseModel):
    model_config = ConfigDict(extra='forbid')
    lease_id: str = Field(pattern=r'^[A-Za-z0-9_-]{43}$')
    report: dict


def create_app(config=None, session_factory=None):
    @asynccontextmanager
    async def lifespan(application):
        application.state.config = config or HostedSettings.load()
        yield

    app = FastAPI(title='SecureSphere-hosted', docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)

    def settings():
        return app.state.config

    def session():
        try:
            factory = session_factory or get_session_factory()
            with factory() as db, db.begin():
                if db.bind.dialect.name == 'postgresql':
                    db.execute(text("SET LOCAL statement_timeout = '5s'"))
                yield db
        except SQLAlchemyError:
            raise HTTPException(503, 'Assessment storage is unavailable.') from None

    def subject(request: Request):
        return settings().subject(request)

    def worker_access(request: Request):
        scheme, _, value = request.headers.get('Authorization', '').partition(' ')
        settings().require_secret(value if scheme.lower() == 'bearer' else '', settings().worker_secret)

    db_session = Depends(session, scope='function')

    def member(user=Depends(subject), db=db_session):
        result = db.get(HostedMember, user)
        if result is None:
            raise HTTPException(403, 'Ask your organization administrator to provision this account.')
        return result

    def fresh_worker(db, now):
        return db.scalar(select(HostedWorker.name).where(HostedWorker.last_seen > now - WORKER_FRESHNESS).limit(1)) is not None

    def assessment(db, identifier, organization):
        row = db.scalar(select(HostedAssessment).where(
            HostedAssessment.assessment_id == identifier, HostedAssessment.organization_id == organization))
        if row is None:
            raise HTTPException(404, 'Assessment not found.')
        return row

    @app.middleware('http')
    async def response_headers(request, call_next):
        if request.method == 'POST':
            length = request.headers.get('Content-Length', '')
            limit = MAX_REPORT_BYTES + 4096 if request.url.path.startswith('/_workers/') else 4096
            if not length.isascii() or not length.isdigit() or len(length) > 10:
                return JSONResponse({'detail': 'A bounded request body is required.'}, 411)
            if int(length) > limit:
                return JSONResponse({'detail': 'Request body too large.'}, 413)
        response = await call_next(request)
        response.headers.update({'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                                 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': CSP})
        return response

    @app.get('/health')
    def health():
        return {'status': 'ok'}

    @app.get('/ready')
    def ready(db=db_session):
        if not fresh_worker(db, datetime.now(UTC)):
            raise HTTPException(503, 'No assessment worker is ready.')
        return {'status': 'ready'}

    @app.get('/')
    def home():
        return RedirectResponse('/demo/')

    @app.get('/scan')
    def scanner_redirect():
        return RedirectResponse('/scan/')

    @app.get('/scan/')
    @app.get('/demo/')
    def assessment_page(request: Request, _=Depends(subject)):
        html = (UI / 'index.html').read_text(encoding='utf-8').replace('/dashboard/assets/', '/scan/assets/')
        markers = '<meta name="securesphere-hosted" content="true">'
        if request.url.path == '/demo/':
            markers += '<meta name="securesphere-demo" content="true">'
        return HTMLResponse(html.replace('</head>', markers + '</head>', 1))

    app.mount('/scan/assets', StaticFiles(directory=UI / 'assets', check_dir=False), name='assets')

    @app.get('/api/v1/demo/report')
    def demo_report(_=Depends(subject)):
        return FileResponse(DEMO_REPORT, media_type='application/json')

    @app.get(PREFIX + '/account')
    def account(user=Depends(subject), db=db_session):
        entry = db.get(HostedMember, user)
        return {'subject': user, 'organization': entry.organization_id if entry else None,
                'role': entry.role if entry else None}

    @app.get(PREFIX + '/capabilities')
    def capabilities(identity=Depends(member), db=db_session):
        available = fresh_worker(db, datetime.now(UTC))
        return {'available': available, 'worker_status': 'ready' if available else 'offline',
                'private_repositories': False, 'can_submit': identity.role == 'member',
                'limits': {'queue_limit': settings().organization_queue_limit, 'snapshot_mib': 256},
                'scope': 'repository_snapshot', 'release_authorization': False}

    @app.post(PREFIX, status_code=202)
    def submit(request: Request, body: AssessmentRequest, identity=Depends(member), db=db_session):
        if identity.role != 'member' or request.headers.get('Origin') != settings().origin:
            raise HTTPException(403, 'Only members can submit from this workspace.')
        try:
            target = validate_github_target(body.repository_url, body.ref)
        except ValueError:
            raise HTTPException(422, 'Enter a GitHub repository URL and a valid optional ref.') from None
        now = datetime.now(UTC)
        if not fresh_worker(db, now):
            raise HTTPException(503, 'Assessment workers are unavailable.')
        if db.bind.dialect.name == 'postgresql':
            db.execute(text('SELECT pg_advisory_xact_lock(237324153)'))
        base = select(func.count()).select_from(HostedAssessment).where(HostedAssessment.status.in_(ACTIVE))
        if (db.scalar(base) >= settings().global_queue_limit
                or db.scalar(base.where(HostedAssessment.organization_id == identity.organization_id))
                >= settings().organization_queue_limit):
            raise HTTPException(429, 'The assessment queue is full.', headers={'Retry-After': '30'})
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        submissions = db.scalar(select(func.count()).select_from(HostedAssessment).where(
            HostedAssessment.organization_id == identity.organization_id, HostedAssessment.created_at >= today))
        if submissions >= settings().daily_limit:
            raise HTTPException(429, 'The organization has used today’s assessment quota.')
        row = HostedAssessment(assessment_id='scan-' + uuid.uuid4().hex[:24],
                               organization_id=identity.organization_id, submitted_by=identity.subject,
                               repository_url=target['repository_url'], ref=target['ref'],
                               created_at=now,
                               progress={'stage': 'queued', 'message': 'Waiting for a scan worker.'})
        db.add(row)
        db.flush()
        return serialize(row)

    @app.get(PREFIX)
    def history(limit: int = Query(20, ge=1, le=50), cursor: str | None = Query(None, max_length=500),
                identity=Depends(member), db=db_session):
        stmt = select(HostedAssessment).where(HostedAssessment.organization_id == identity.organization_id)
        rows, next_cursor = _page(db, stmt.options(defer(HostedAssessment.report)), HostedAssessment,
                                  limit, cursor, 'hosted-assessments:' + identity.organization_id)
        return {'items': [serialize(row, False) for row in rows], 'next_cursor': next_cursor}

    @app.get(PREFIX + '/{identifier}')
    def detail(identifier: str, identity=Depends(member), db=db_session):
        return serialize(assessment(db, identifier, identity.organization_id))

    @app.get(PREFIX + '/{identifier}/report')
    def report(identifier: str, identity=Depends(member), db=db_session):
        row = assessment(db, identifier, identity.organization_id)
        if row.status not in TERMINAL:
            raise HTTPException(409, 'This assessment is still running.')
        return JSONResponse(serialize(row), headers={'Content-Disposition': f'attachment; filename="{row.assessment_id}.json"'})

    @app.get(PREFIX + '/{identifier}/sbom')
    def sbom(identifier: str, identity=Depends(member), db=db_session):
        row = assessment(db, identifier, identity.organization_id)
        payload = serialize(row)
        inventory = payload.get('inventory') or {}
        document = inventory.get('sbom') or inventory.get('cyclonedx')
        if not document:
            raise HTTPException(404, 'No SBOM was produced.')
        return JSONResponse(document, headers={'Content-Disposition': f'attachment; filename="{row.assessment_id}.cdx.json"'})

    def record_heartbeat(db, worker, now):
        dialect = db.bind.dialect.name
        if dialect == 'postgresql':
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        db.execute(insert(HostedWorker).values(name=worker, last_seen=now).on_conflict_do_update(
            index_elements=['name'], set_={'last_seen': now}))

    @app.post('/_workers/heartbeat', status_code=204, dependencies=[Depends(worker_access)])
    def heartbeat(body: WorkerClaim, db=db_session):
        record_heartbeat(db, body.worker, datetime.now(UTC))
        return Response(status_code=204)

    @app.post('/_workers/claim', dependencies=[Depends(worker_access)])
    def claim_job(body: WorkerClaim, db=db_session):
        now = datetime.now(UTC)
        record_heartbeat(db, body.worker, now)
        return {'job': claim(db, now)}

    @app.post('/_workers/{identifier}/complete', status_code=204, dependencies=[Depends(worker_access)])
    def complete_job(identifier: str, body: WorkerResult, db=db_session):
        now = datetime.now(UTC)
        row = db.scalar(select(HostedAssessment).where(HostedAssessment.assessment_id == identifier).with_for_update())
        if row is None or row.lease_id != body.lease_id:
            raise HTTPException(409, 'The worker no longer owns this lease.')
        try:
            data = canonical_report(body.report)
            valid = len(data) <= MAX_REPORT_BYTES and valid_result(row, body.report)
        except (TypeError, ValueError, OverflowError):
            valid = False
        if not valid:
            raise HTTPException(422, 'Invalid assessment result.')
        if row.status in TERMINAL and row.report_sha256 == hashlib.sha256(data).hexdigest():
            return Response(status_code=204)
        if row.status != 'running' or not row.lease_expires_at or utc(row.lease_expires_at) <= now:
            raise HTTPException(409, 'The worker no longer owns this lease.')
        finish(row, body.report, now)
        return Response(status_code=204)

    return app


app = create_app()

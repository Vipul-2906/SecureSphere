"""Durable read-only repository analysis, separate from release authorization."""
from datetime import datetime,timezone,timedelta
import hashlib
import json
import os
import re
import secrets
import uuid

from fastapi import APIRouter,Depends,HTTPException,Query
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader,HTTPBearer,HTTPAuthorizationCredentials
from pydantic import BaseModel,ConfigDict,Field
from sqlalchemy import select,func,text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import load_only

from app.db.models import RepositoryAssessment,AssessmentWorkerState,AuditEvent
from app.db.session import get_session_factory
from app.reporting import _configured_token,_page

TERMINAL={'completed','partial','failed'}
QUEUE_LIMIT=10
bearer=HTTPBearer(auto_error=False)
key_header=APIKeyHeader(name='X-API-Key',auto_error=False)

def canonical_report(report):
    return json.dumps(report,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')

def read_access(key:str|None=Depends(key_header),credentials:HTTPAuthorizationCredentials|None=Depends(bearer)):
    if key is not None:
        expected=os.environ.get('SECURESPHERE_API_KEY','')
        if expected and secrets.compare_digest(key.encode(),expected.encode()):return
    elif credentials is not None:
        try:
            expected=_configured_token('SECURESPHERE_REPORTING_TOKEN')
            if secrets.compare_digest(credentials.credentials.encode(),expected.encode()):return
        except (ValueError,OSError,UnicodeError):pass
    raise HTTPException(401,'Invalid or missing assessment credential.')

def _session(readonly=False):
    try:
        with get_session_factory()() as session,session.begin():
            if readonly:session.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY'))
            session.execute(text("SET LOCAL statement_timeout='5s'"))
            yield session
    except (SQLAlchemyError,RuntimeError,ValueError):
        raise HTTPException(503,'Assessment storage is unavailable.') from None

def assessment_session():
    yield from _session()

def assessment_read_session():
    yield from _session(True)

class AssessmentRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    repository_url:str=Field(min_length=3,max_length=300)
    ref:str|None=Field(default=None,max_length=200)

def _worker(session):
    return session.scalar(select(AssessmentWorkerState).where(
        AssessmentWorkerState.last_seen>datetime.now(timezone.utc)-timedelta(seconds=45)
    ).order_by(AssessmentWorkerState.last_seen.desc()).limit(1))

def capabilities(session):
    worker=_worker(session)
    return {'available':worker is not None,'worker_status':'offline' if worker is None else 'busy' if worker.busy else 'ready',
        'private_repositories':bool(worker and worker.private_repositories),
        'limits':{'queue_limit':QUEUE_LIMIT,'snapshot_mib':256},
        'checks':['secrets','dependencies','sbom','configuration','static_analysis'],
        'scope':'repository_snapshot','release_authorization':False}

def serialize(row,detail=True):
    output={'assessment_id':row.assessment_id,'repository_url':row.repository_url,'ref':row.ref,
        'commit':row.commit_sha,'status':row.status,'created_at':row.created_at.isoformat(),
        'started_at':row.started_at.isoformat() if row.started_at else None,
        'completed_at':row.completed_at.isoformat() if row.completed_at else None,
        'progress':row.progress,'summary':row.summary,'report_sha256':row.report_sha256,
        'decision':row.summary.get('decision','incomplete')}
    if detail:
        payload=row.report or {}
        output={**payload,**output,'report_payload':payload,
            'integrity':'verified' if row.report is not None and hashlib.sha256(canonical_report(payload)).hexdigest()==row.report_sha256 else 'not_finalized'}
        if row.report is not None and output['integrity']!='verified':
            raise HTTPException(503,'Stored assessment report failed its integrity check.')
    return output

def _assessment(session,identifier):
    if not re.fullmatch(r'scan-[a-f0-9]{24}',identifier):raise HTTPException(404,'Assessment not found.')
    row=session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id==identifier))
    if row is None:raise HTTPException(404,'Assessment not found.')
    return row

def create_router(write_access):
    router=APIRouter(prefix='/api/v1/assessments',tags=['Repository assessments'])

    @router.get('/capabilities',dependencies=[Depends(read_access)])
    def get_capabilities(session=Depends(assessment_read_session)):
        return capabilities(session)

    @router.post('',status_code=202,dependencies=[Depends(write_access)])
    def submit(body:AssessmentRequest,session=Depends(assessment_session)):
        from app.services.github_assessment import validate_github_target
        try:target=validate_github_target(body.repository_url,body.ref)
        except ValueError:
            raise HTTPException(422,'Use a GitHub repository URL and an optional valid branch, tag or commit ref.') from None
        session.execute(text('SELECT pg_advisory_xact_lock(733001)'))
        if not _worker(session):raise HTTPException(503,'Assessment worker is offline. Start the assessment profile and retry.')
        count=session.scalar(select(func.count()).select_from(RepositoryAssessment).where(RepositoryAssessment.status.in_(['queued','running'])))
        if count>=QUEUE_LIMIT:raise HTTPException(429,'Assessment queue is full. Wait for a running scan to finish.',headers={'Retry-After':'30'})
        row=RepositoryAssessment(assessment_id='scan-'+uuid.uuid4().hex[:24],repository_url=target['repository_url'],
            ref=target.get('ref'),status='queued',progress={'stage':'queued','message':'Waiting for the assessment worker.'},summary={})
        session.add(row);session.flush()
        session.add(AuditEvent(event_type='assessment.queued',actor='assessment-operator',details={
            'assessment_id':row.assessment_id,'repository_url':row.repository_url,'ref':row.ref}))
        return serialize(row)

    @router.get('',dependencies=[Depends(read_access)])
    def history(limit:int=Query(20,ge=1,le=50),cursor:str|None=Query(None,max_length=500),session=Depends(assessment_read_session)):
        statement=select(RepositoryAssessment).options(load_only(RepositoryAssessment.id,RepositoryAssessment.assessment_id,
            RepositoryAssessment.repository_url,RepositoryAssessment.ref,RepositoryAssessment.commit_sha,RepositoryAssessment.status,
            RepositoryAssessment.progress,RepositoryAssessment.summary,RepositoryAssessment.report_sha256,RepositoryAssessment.created_at,
            RepositoryAssessment.started_at,RepositoryAssessment.completed_at))
        rows,next_cursor=_page(session,statement,RepositoryAssessment,limit,cursor,'repository-assessments-v1')
        return {'items':[serialize(row,False) for row in rows],'next_cursor':next_cursor}

    @router.get('/{identifier}',dependencies=[Depends(read_access)])
    def detail(identifier:str,session=Depends(assessment_read_session)):
        return serialize(_assessment(session,identifier))

    @router.get('/{identifier}/report',dependencies=[Depends(read_access)])
    def report(identifier:str,session=Depends(assessment_read_session)):
        row=_assessment(session,identifier)
        if row.status not in TERMINAL:raise HTTPException(409,'This assessment is still running.')
        return JSONResponse(serialize(row),headers={'Content-Disposition':f'attachment; filename="{row.assessment_id}.json"'})

    @router.get('/{identifier}/sbom',dependencies=[Depends(read_access)])
    def sbom(identifier:str,session=Depends(assessment_read_session)):
        row=_assessment(session,identifier);payload=serialize(row)
        inventory=payload.get('inventory') or {}
        content=inventory.get('sbom') or inventory.get('cyclonedx') or (inventory if inventory.get('bomFormat') else None)
        if content is None:raise HTTPException(404,'No SBOM was produced for this assessment.')
        return JSONResponse(content,headers={'Content-Disposition':f'attachment; filename="{row.assessment_id}.cdx.json"'})
    return router

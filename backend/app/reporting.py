"""Read-only reporting. These observations never authorize a release."""
import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import secrets
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import case, func, select, text, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, load_only

from app.db.models import AuditEvent, EvidenceRecord, PipelineRun, PolicyDecision, policy_decision_evidence
from app.db.session import get_session_factory
from app.services.runtime_verifier import image_is_revoked

STAGES = ('source', 'dependency', 'sbom', 'build', 'signing', 'container', 'deployment', 'runtime')
RUN_STATUSES = ('created', 'running', 'completed', 'failed')
CHECK_STATUSES = ('pass', 'warn', 'fail')
DECISIONS = ('allow', 'deny', 'review')
SCOPES = ('verification', 'deployment-admission', 'runtime-image-revocation', 'other')
bearer = HTTPBearer(auto_error=False)


def _configured_token(name):
    value, filename = os.environ.get(name, ''), os.environ.get(name + '_FILE', '')
    if value and filename:
        raise ValueError('Ambiguous token configuration')
    if filename:
        with Path(filename).open('r', encoding='ascii') as source:
            value = source.read(258).strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', value):
        raise ValueError('A dedicated token of 32-256 URL-safe characters is required')
    if value == os.environ.get('SECURESPHERE_API_KEY'):
        raise ValueError('Reporting and write credentials must differ')
    return value


def _authenticate(name, credentials):
    try:
        expected = _configured_token(name)
    except (ValueError, OSError, UnicodeError):
        raise HTTPException(503, 'Read-only authentication is not configured.') from None
    if credentials is None or not secrets.compare_digest(credentials.credentials.encode(), expected.encode()):
        raise HTTPException(401, 'Invalid or missing read-only token.', headers={'WWW-Authenticate': 'Bearer'})


def require_reporting(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    _authenticate('SECURESPHERE_REPORTING_TOKEN', credentials)


def require_metrics(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    _authenticate('SECURESPHERE_METRICS_TOKEN', credentials)


def reporting_session():
    """A consistent, read-only PostgreSQL snapshot with a bounded statement time."""
    try:
        with get_session_factory()() as session, session.begin():
            session.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY'))
            session.execute(text("SET LOCAL statement_timeout = '5s'"))
            yield session
    except (SQLAlchemyError, RuntimeError, ValueError):
        raise HTTPException(503, 'Reporting data is unavailable.') from None


router = APIRouter(prefix='/api/v1/reporting', dependencies=[Depends(require_reporting)])
metrics_router = APIRouter()


def _page(session, statement, model, limit, cursor, scope):
    fingerprint = hashlib.sha256(scope.encode()).hexdigest()[:20]
    if cursor:
        try:
            decoded = base64.b64decode(cursor.encode(), altchars=b'-_', validate=True)
            stamp, identifier, binding = json.loads(decoded)
            stamp = datetime.fromisoformat(stamp)
            if stamp.tzinfo is None or binding != fingerprint:
                raise ValueError('Wrong cursor scope')
            identifier = UUID(identifier)
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            raise HTTPException(422, 'Invalid pagination cursor.') from None
        statement = statement.where(tuple_(model.created_at, model.id) < tuple_(stamp, identifier))
    rows = list(session.execute(statement.order_by(model.created_at.desc(), model.id.desc()).limit(limit + 1)).scalars())
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1]
        next_cursor = base64.urlsafe_b64encode(json.dumps([last.created_at.isoformat(), str(last.id), fingerprint]).encode()).decode()
    return rows[:limit], next_cursor


def _run(session, run_id):
    run = session.execute(select(PipelineRun).where(PipelineRun.external_run_id == run_id)).scalar_one_or_none()
    if run is None:
        raise HTTPException(404, 'Run not found.')
    return run


def _run_json(row):
    return dict(run_id=row.external_run_id, repository=row.repository, commit_sha=row.commit_sha, status=row.status,
                created_at=row.created_at, started_at=row.started_at, completed_at=row.completed_at)


def _evidence_json(row):
    return dict(evidence_id=row.evidence_id, stage=row.stage, status=row.status, tool_name=row.tool_name,
                findings_count=row.findings_count, summary=row.summary, content_sha256=row.content_sha256, created_at=row.created_at)


def _decision_json(row):
    return dict(decision_id=str(row.id), policy_id=row.policy_id, policy_version=row.policy_version, decision=row.decision,
                rationale=row.rationale, finalized_at=row.finalized_at, created_at=row.created_at)


def _revocations():
    return select(PolicyDecision).where(PolicyDecision.policy_id == 'securesphere-runtime-trust',
        PolicyDecision.decision == 'deny', PolicyDecision.finalized_at.is_not(None))


def _counts(session):
    runs = dict(session.execute(select(PipelineRun.status, func.count()).group_by(PipelineRun.status)).all())
    evidence = {(a, b): n for a, b, n in session.execute(select(EvidenceRecord.stage, EvidenceRecord.status,
        func.count()).group_by(EvidenceRecord.stage, EvidenceRecord.status))}
    scope = case((PolicyDecision.details['policy_scope'].astext.in_(SCOPES[:-1]),
                  PolicyDecision.details['policy_scope'].astext), else_='other')
    decisions = {(a, b, s): n for a, b, s, n in session.execute(select(PolicyDecision.decision,
        PolicyDecision.finalized_at.is_not(None), scope, func.count()).group_by(
            PolicyDecision.decision, PolicyDecision.finalized_at.is_not(None), scope))}
    revoked = session.execute(select(func.count(func.distinct(PolicyDecision.details['image_digest'].astext))).where(
        PolicyDecision.id.in_(_revocations().with_only_columns(PolicyDecision.id)))).scalar_one()
    return runs, evidence, decisions, revoked


@router.get('/summary')
def summary(session: Session = Depends(reporting_session)):
    runs, evidence, decisions, revoked = _counts(session)
    return {'observed_at': datetime.now(timezone.utc), 'runs': {s: runs.get(s, 0) for s in RUN_STATUSES},
        'evidence': [{'stage': s, 'status': v, 'count': evidence.get((s, v), 0)} for s in STAGES for v in CHECK_STATUSES],
        'decisions': [{'decision': d, 'finalized': f, 'scope': s, 'count': decisions.get((d, f, s), 0)}
                      for s in SCOPES for d in DECISIONS for f in (False, True)],
        'runtime_revoked_images': revoked, 'reporting_only': True, 'sensor_coverage': 'not_assessed',
        'verification_stages': [] if os.environ.get('SECURESPHERE_DELIVERY_PROFILE')=='assessment' else list(STAGES[:6] if os.environ.get('SECURESPHERE_RUNNER_URL') else STAGES[:3]),
        'execution_mode': 'repository_assessments' if os.environ.get('SECURESPHERE_DELIVERY_PROFILE')=='assessment' else 'trusted_runner_configured' if os.environ.get('SECURESPHERE_RUNNER_URL') else 'local_api',
        'deployment_configured': os.environ.get('SECURESPHERE_DEPLOYMENT_ENABLED') == 'true'}


@router.get('/runs')
def runs(status: Literal['created', 'running', 'completed', 'failed'] | None = None,
         q: str = Query('', max_length=120), limit: int = Query(25, ge=1, le=100),
         cursor: str | None = Query(None, max_length=512), session: Session = Depends(reporting_session)):
    stmt = select(PipelineRun)
    if status:
        stmt = stmt.where(PipelineRun.status == status)
    if q:
        escaped = q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        stmt = stmt.where(PipelineRun.external_run_id.ilike('%' + escaped + '%', escape='\\'))
    rows, next_cursor = _page(session, stmt, PipelineRun, limit, cursor, f'runs:{status}:{q}')
    return {'items': [_run_json(r) for r in rows], 'next_cursor': next_cursor}


@router.get('/runs/{run_id}')
def run_detail(run_id: str, session: Session = Depends(reporting_session)):
    run = _run(session, run_id)
    # A digest can be revoked by another run; never derive trust from this run's status.
    digests = session.execute(select(EvidenceRecord.payload['details']['image_digest'].astext).where(
        EvidenceRecord.pipeline_run_id == run.id, EvidenceRecord.stage == 'container')).scalars().all()
    images = [{'image_digest': d, 'release_trust': 'untrusted' if image_is_revoked(session, d) else 'not_revoked'}
              for d in sorted({d for d in digests if d and re.fullmatch(r'sha256:[a-f0-9]{64}', d)})]
    ranked = select(EvidenceRecord.id, func.row_number().over(partition_by=EvidenceRecord.stage,
        order_by=(EvidenceRecord.created_at.desc(), EvidenceRecord.id.desc())).label('position')).where(
        EvidenceRecord.pipeline_run_id == run.id).subquery()
    latest = session.execute(select(EvidenceRecord).options(load_only(EvidenceRecord.stage, EvidenceRecord.evidence_id,
        EvidenceRecord.status, EvidenceRecord.created_at)).where(EvidenceRecord.id.in_(
            select(ranked.c.id).where(ranked.c.position == 1)))).scalars()
    stages = {r.stage: dict(evidence_id=r.evidence_id, status=r.status, created_at=r.created_at) for r in latest}
    return {**_run_json(run), 'images': images, 'latest_evidence': stages, 'reporting_only': True,
            'admission_required': True, 'sensor_coverage': 'not_assessed'}


@router.get('/runs/{run_id}/evidence')
def evidence_list(run_id: str, stage: Literal['source','dependency','sbom','build','signing','container','deployment','runtime'] | None = None,
                  limit: int = Query(25, ge=1, le=100), cursor: str | None = Query(None, max_length=512),
                  session: Session = Depends(reporting_session)):
    run = _run(session, run_id)
    stmt = select(EvidenceRecord).options(load_only(EvidenceRecord.id, EvidenceRecord.evidence_id, EvidenceRecord.stage,
        EvidenceRecord.status, EvidenceRecord.tool_name, EvidenceRecord.findings_count, EvidenceRecord.summary,
        EvidenceRecord.content_sha256, EvidenceRecord.created_at)).where(EvidenceRecord.pipeline_run_id == run.id)
    if stage:
        stmt = stmt.where(EvidenceRecord.stage == stage)
    rows, next_cursor = _page(session, stmt, EvidenceRecord, limit, cursor, f'evidence:{run_id}:{stage}')
    return {'items': [_evidence_json(r) for r in rows], 'next_cursor': next_cursor}


@router.get('/evidence/{evidence_id}')
def evidence_detail(evidence_id: str, session: Session = Depends(reporting_session)):
    row = session.execute(select(EvidenceRecord).where(EvidenceRecord.evidence_id == evidence_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, 'Evidence not found.')
    canonical = json.dumps(row.payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    if len(canonical) > 4 * 1024 * 1024:
        raise HTTPException(413, 'Evidence exceeds the reporting detail limit.')
    return {**_evidence_json(row), 'payload': row.payload,
        'integrity': 'valid' if hashlib.sha256(canonical).hexdigest() == row.content_sha256 else 'mismatch',
        'integrity_scope': 'stored_payload_sha256_only'}


@router.get('/runs/{run_id}/decisions')
def decision_list(run_id: str, limit: int = Query(25, ge=1, le=100), cursor: str | None = Query(None, max_length=512),
                  session: Session = Depends(reporting_session)):
    run = _run(session, run_id)
    stmt = select(PolicyDecision).options(load_only(PolicyDecision.id, PolicyDecision.policy_id, PolicyDecision.policy_version,
        PolicyDecision.decision, PolicyDecision.rationale, PolicyDecision.finalized_at, PolicyDecision.created_at)).where(PolicyDecision.pipeline_run_id == run.id)
    rows, next_cursor = _page(session, stmt, PolicyDecision, limit, cursor, f'decisions:{run_id}')
    return {'items': [_decision_json(r) for r in rows], 'next_cursor': next_cursor}


@router.get('/decisions/{decision_id}')
def decision_detail(decision_id: UUID, session: Session = Depends(reporting_session)):
    row = session.get(PolicyDecision, decision_id)
    if row is None:
        raise HTTPException(404, 'Decision not found.')
    evidence = session.execute(select(EvidenceRecord.evidence_id).join(policy_decision_evidence,
        EvidenceRecord.id == policy_decision_evidence.c.evidence_record_id).where(
        policy_decision_evidence.c.policy_decision_id == row.id).order_by(EvidenceRecord.evidence_id)).scalars().all()
    return {**_decision_json(row), 'details': row.details, 'evidence_ids': evidence}


@router.get('/audit')
def audit(run_id: str | None = Query(None, max_length=100), event_type: str | None = Query(None, max_length=100),
          limit: int = Query(25, ge=1, le=100), cursor: str | None = Query(None, max_length=512),
          session: Session = Depends(reporting_session)):
    stmt = select(AuditEvent)
    if run_id:
        stmt = stmt.where(AuditEvent.pipeline_run_id == _run(session, run_id).id)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type == event_type)
    rows, next_cursor = _page(session, stmt, AuditEvent, limit, cursor, f'audit:{run_id}:{event_type}')
    return {'items': [dict(event_id=str(r.id), event_type=r.event_type, actor=r.actor, details=r.details,
        evidence_record_id=r.evidence_record_id, policy_decision_id=r.policy_decision_id, created_at=r.created_at) for r in rows],
        'next_cursor': next_cursor}


@metrics_router.get('/metrics', dependencies=[Depends(require_metrics)], include_in_schema=False)
def metrics(session: Session = Depends(reporting_session)):
    runs, evidence, decisions, revoked = _counts(session)
    lines = []
    def metric(name, help_text, samples):
        lines.extend([f'# HELP {name} {help_text}', f'# TYPE {name} gauge'])
        lines.extend(f'{name}{labels} {value}' for labels, value in samples)
    metric('securesphere_runs', 'Persisted verification runs by workflow status; completed is not admission.',
           [(f'{{status="{s}"}}', runs.get(s, 0)) for s in RUN_STATUSES])
    metric('securesphere_evidence_records', 'Persisted evidence records by stage and verdict.',
           [(f'{{stage="{s}",status="{v}"}}', evidence.get((s, v), 0)) for s in STAGES for v in CHECK_STATUSES])
    metric('securesphere_policy_decisions', 'Persisted decisions; scopes are not interchangeable.',
           [(f'{{decision="{d}",finalized="{str(f).lower()}",scope="{s}"}}', decisions.get((d, f, s), 0))
            for s in SCOPES for d in DECISIONS for f in (False, True)])
    metric('securesphere_runtime_revoked_images', 'Distinct image digests with a finalized runtime deny.', [('', revoked)])
    metric('securesphere_reporting_snapshot_timestamp_seconds', 'Wall clock of the database reporting snapshot.',
           [('', datetime.now(timezone.utc).timestamp())])
    return Response('\n'.join(lines) + '\n', media_type='text/plain; version=0.0.4; charset=utf-8')

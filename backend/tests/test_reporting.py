"""Reporting authorization, real PostgreSQL queries and read-only boundaries."""
from datetime import datetime, timezone
import hashlib
import json
import os
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import reporting
from app.main import app
from app.db.models import AuditEvent, EvidenceRecord, PipelineRun, PolicyDecision, policy_decision_evidence

REPORT_TOKEN = 'reporting-test-' + 'r' * 40
METRICS_TOKEN = 'metrics-test-' + 'm' * 40


@pytest.fixture(autouse=True)
def reporting_tokens(monkeypatch):
    monkeypatch.setenv('SECURESPHERE_REPORTING_TOKEN', REPORT_TOKEN)
    monkeypatch.setenv('SECURESPHERE_METRICS_TOKEN', METRICS_TOKEN)
    monkeypatch.delenv('SECURESPHERE_REPORTING_TOKEN_FILE', raising=False)
    monkeypatch.delenv('SECURESPHERE_METRICS_TOKEN_FILE', raising=False)


@pytest.mark.parametrize('path,headers', [('/api/v1/reporting/summary', {}),
    ('/api/v1/reporting/summary', {'X-API-Key': 'test-api-key'}),
    ('/api/v1/reporting/summary', {'Authorization': 'Bearer ' + METRICS_TOKEN}),
    ('/metrics', {'Authorization': 'Bearer ' + REPORT_TOKEN}), ('/metrics', {})])
def test_reporting_credentials_are_required_and_scoped(path, headers):
    with TestClient(app) as client:
        response = client.get(path, headers=headers)
    assert response.status_code == 401
    assert response.headers['cache-control'] == 'no-store'


@pytest.mark.parametrize('mode', ['missing', 'short', 'write-key', 'ambiguous', 'file'])
def test_reporting_token_configuration(monkeypatch, tmp_path, mode):
    if mode == 'missing': monkeypatch.delenv('SECURESPHERE_REPORTING_TOKEN')
    elif mode == 'short': monkeypatch.setenv('SECURESPHERE_REPORTING_TOKEN', 'short')
    elif mode == 'write-key': monkeypatch.setenv('SECURESPHERE_API_KEY', REPORT_TOKEN)
    else:
        filename = tmp_path / 'token.txt'
        filename.write_text(REPORT_TOKEN + '\n')
        monkeypatch.setenv('SECURESPHERE_REPORTING_TOKEN_FILE', str(filename))
        if mode == 'file': monkeypatch.delenv('SECURESPHERE_REPORTING_TOKEN')
    if mode == 'file':
        assert reporting._configured_token('SECURESPHERE_REPORTING_TOKEN') == REPORT_TOKEN
    else:
        with TestClient(app) as client:
            assert client.get('/api/v1/reporting/summary', headers={'Authorization': 'Bearer ' + REPORT_TOKEN}).status_code == 503


def test_reporting_credential_cannot_invoke_write_api():
    with TestClient(app) as client:
        assert client.post('/api/v1/pipeline/verify', headers={'Authorization': 'Bearer ' + REPORT_TOKEN}).status_code == 401


def test_dashboard_is_self_contained_with_strict_headers():
    with TestClient(app) as client:
        response = client.get('/dashboard/')
        assert response.status_code == 200
        assert 'script-src \'self\'' in response.headers['content-security-policy']
        assert 'unsafe-inline' not in response.headers['content-security-policy']
        assert '<title>SecureSphere' in response.text and REPORT_TOKEN not in response.text
        assert client.get('/dashboard/../reporting.py').status_code == 404


@pytest.fixture
def reporting_db():
    url = os.environ.get('SECURESPHERE_TEST_DATABASE_URL')
    if not url: pytest.skip('Disposable migrated PostgreSQL required')
    engine = create_engine(url)
    with engine.connect() as connection:
        outer = connection.begin()
        with Session(bind=connection, join_transaction_mode='create_savepoint') as session:
            now = datetime.now(timezone.utc)
            runs = [PipelineRun(external_run_id=f'report-run-{n}', status='completed', repository='<script>alert(1)</script>',
                commit_sha='a'*40, created_at=now, started_at=now, completed_at=now) for n in range(4)]
            runs.append(PipelineRun(external_run_id='report-literal%_run', status='failed'))
            session.add_all(runs); session.flush()
            payload = {'stage':'container', 'details':{'image_digest':'sha256:'+'b'*64}, 'summary':'Unicode café'}
            records = [EvidenceRecord(evidence_id=f'report-ev-{n}', pipeline_run_id=runs[0].id, stage='container', status='pass',
                tool_name='fixture', findings_count=0, summary='Read-only reporting fixture', payload=payload,
                content_sha256=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest(), created_at=now) for n in range(3)]
            records.append(EvidenceRecord(evidence_id='report-ev-mismatch', pipeline_run_id=runs[0].id, stage='source', status='pass',
                tool_name='fixture', findings_count=0, summary='Controlled corrupt hash', payload={'x':1}, content_sha256='0'*64))
            session.add_all(records); session.flush()
            # Another run revokes this image; the displayed run stays completed.
            decision = PolicyDecision(pipeline_run_id=runs[1].id,policy_id='securesphere-runtime-trust',policy_version='1',
                decision='deny',rationale='controlled runtime fixture',details={'image_digest':'sha256:'+'b'*64,'policy_scope':'runtime-image-revocation'})
            session.add(decision); session.flush()
            session.execute(policy_decision_evidence.insert().values(policy_decision_id=decision.id,evidence_record_id=records[0].id))
            decision.finalized_at=now; session.flush()
            session.add(AuditEvent(event_type='runtime.alert_uncorrelated',actor='test',details={'reason':'no matching Pod'}));session.flush()
            session.commit()
            decision_id=str(decision.id)
        def dependency():
            with Session(bind=connection, join_transaction_mode='create_savepoint') as session:
                yield session
        app.dependency_overrides[reporting.reporting_session] = dependency
        with TestClient(app, headers={'Authorization':'Bearer '+REPORT_TOKEN}) as client:
            yield client, connection, decision_id
        app.dependency_overrides.pop(reporting.reporting_session, None)
        outer.rollback()
    engine.dispose()


def test_runs_pagination_has_no_duplicates_on_equal_timestamps_and_filters_are_bound(reporting_db):
    client, _, _ = reporting_db
    path='/api/v1/reporting/runs?limit=2&q=report-run-'
    first=client.get(path).json(); second=client.get(path+'&cursor='+first['next_cursor']).json()
    assert len({r['run_id'] for r in first['items']+second['items']}) == 4
    assert second['next_cursor'] is None
    assert client.get('/api/v1/reporting/runs?limit=2&status=failed&cursor='+first['next_cursor']).status_code == 422
    literal=client.get('/api/v1/reporting/runs?q=%25_').json()
    assert [r['run_id'] for r in literal['items']] == ['report-literal%_run']


@pytest.mark.parametrize('query', ['limit=0', 'limit=101', 'status=unknown', 'cursor=garbage', 'cursor=W10='])
def test_reporting_rejects_invalid_pagination_and_filter_inputs(reporting_db, query):
    assert reporting_db[0].get('/api/v1/reporting/runs?'+query).status_code == 422


def test_reporting_shows_revocation_across_runs_without_changing_completed_status(reporting_db):
    client, connection, _ = reporting_db
    result=client.get('/api/v1/reporting/runs/report-run-0').json()
    assert result['status']=='completed' and result['images'][0]['release_trust']=='untrusted'
    assert result['admission_required'] and result['sensor_coverage']=='not_assessed'
    assert result['latest_evidence']['container']['status']=='pass'
    assert 'metadata' not in result
    assert client.get('/api/v1/reporting/runs/no-such-run').status_code==404
    assert connection.execute(select(PipelineRun.status).where(PipelineRun.external_run_id=='report-run-0')).scalar_one()=='completed'


def test_evidence_integrity_and_decision_links_and_uncorrelated_audit(reporting_db):
    client, _, decision_id=reporting_db
    assert client.get('/api/v1/reporting/evidence/report-ev-0').json()['integrity']=='valid'
    assert client.get('/api/v1/reporting/evidence/report-ev-mismatch').json()['integrity']=='mismatch'
    assert client.get('/api/v1/reporting/evidence/absent').status_code==404
    listing=client.get('/api/v1/reporting/runs/report-run-0/evidence?stage=container&limit=2').json()
    assert len(listing['items'])==2 and listing['next_cursor'] and 'payload' not in listing['items'][0]
    assert client.get('/api/v1/reporting/decisions/'+decision_id).json()['evidence_ids']==['report-ev-0']
    assert len(client.get('/api/v1/reporting/runs/report-run-1/decisions').json()['items'])==1
    assert client.get('/api/v1/reporting/decisions/'+str(uuid4())).status_code==404
    assert client.get('/api/v1/reporting/audit?event_type=runtime.alert_uncorrelated').json()['items'][0]['actor']=='test'


def test_summary_and_metrics_use_persisted_counts_and_bounded_labels(reporting_db):
    client, _, _=reporting_db
    summary=client.get('/api/v1/reporting/summary').json()
    assert summary['runs']['completed']>=4 and summary['runtime_revoked_images']==1
    assert summary['reporting_only'] and summary['sensor_coverage']=='not_assessed'
    response=client.get('/metrics',headers={'Authorization':'Bearer '+METRICS_TOKEN})
    assert response.status_code==200 and response.headers['content-type'].startswith('text/plain; version=0.0.4')
    assert 'securesphere_runtime_revoked_images 1' in response.text
    assert 'scope="runtime-image-revocation"' in response.text
    assert 'report-run-' not in response.text and 'sha256:' not in response.text
    assert response.text.endswith('\n')


def test_real_reporting_transaction_is_read_only_and_has_timeout(monkeypatch):
    url=os.environ.get('SECURESPHERE_TEST_DATABASE_URL')
    if not url: pytest.skip('Disposable migrated PostgreSQL required')
    engine=create_engine(url)
    monkeypatch.setattr(reporting, 'get_session_factory', lambda: lambda: Session(engine))
    dependency=reporting.reporting_session()
    session=next(dependency)
    assert session.execute(text('SHOW transaction_read_only')).scalar_one()=='on'
    assert session.execute(text('SHOW transaction_isolation')).scalar_one()=='repeatable read'
    assert session.execute(text('SHOW statement_timeout')).scalar_one()=='5s'
    with pytest.raises(DBAPIError): session.execute(text("INSERT INTO pipeline_runs (id,external_run_id) VALUES (:id,'should-not-write')"),{'id':uuid4()})
    dependency.close(); engine.dispose()


def test_reporting_database_errors_are_sanitized(monkeypatch):
    def unavailable(): raise RuntimeError('private password and host')
    monkeypatch.setattr(reporting,'get_session_factory',unavailable)
    with TestClient(app,headers={'Authorization':'Bearer '+REPORT_TOKEN}) as client:
        response=client.get('/api/v1/reporting/summary')
    assert response.status_code==503 and 'private' not in response.text

"""Assessment authorization and durable PostgreSQL worker/report boundaries.

Scanner output is a controlled fixture here, not a scanner-accuracy claim. Every
database probe uses an outer rollback and nested sessions, so immutable reports
and audit rows do not need deletion and cannot pollute the operational database.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from threading import BoundedSemaphore, Event
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import assessments, assessment_worker
from app.db.models import AssessmentWorkerState, AuditEvent, RepositoryAssessment
from app.main import app


BASE = '/api/v1/assessments'
KEY = {'X-API-Key': 'test-api-key'}
REPORT_TOKEN = 'assessment-report-' + 'r' * 40
READ = {'Authorization': 'Bearer ' + REPORT_TOKEN}
TARGET = {'repository_url': 'https://github.com/octocat/Hello-World', 'ref': 'master'}


@pytest.fixture(autouse=True)
def assessment_credentials(monkeypatch):
    monkeypatch.setenv('SECURESPHERE_REPORTING_TOKEN', REPORT_TOKEN)
    monkeypatch.delenv('SECURESPHERE_REPORTING_TOKEN_FILE', raising=False)


@pytest.mark.parametrize('method,path,headers', [
    ('get', BASE, {}),
    ('get', BASE + '/capabilities', {}),
    ('get', BASE + '/scan-' + 'a' * 24, {}),
    ('get', BASE + '/scan-' + 'a' * 24 + '/report', {}),
    ('get', BASE, {'X-API-Key': 'wrong-key'}),
    ('post', BASE, {}),
    ('post', BASE, READ),
])
def test_assessment_credentials_are_required_before_storage(method, path, headers, monkeypatch):
    def must_not_connect():
        raise AssertionError('Unauthenticated requests must not access storage')
    monkeypatch.setattr(assessments, 'get_session_factory', must_not_connect)
    with TestClient(app) as client:
        response = getattr(client, method)(path, headers=headers, **({'json': TARGET} if method == 'post' else {}))
    assert response.status_code == 401


def test_assessment_storage_errors_are_sanitized(monkeypatch):
    def unavailable():
        raise RuntimeError('private database password and hostname')
    monkeypatch.setattr(assessments, 'get_session_factory', unavailable)
    with TestClient(app) as client:
        response = client.get(BASE, headers=KEY)
    assert response.status_code == 503
    assert response.json()['detail'] == 'Assessment storage is unavailable.'
    assert 'password' not in response.text and 'hostname' not in response.text


@pytest.fixture
def assessment_db(monkeypatch):
    url = os.environ.get('SECURESPHERE_TEST_DATABASE_URL')
    if not url:
        pytest.skip('Fresh migrated disposable PostgreSQL required')
    engine = create_engine(url)
    with engine.connect() as connection:
        outer = connection.begin()
        def factory():
            return Session(bind=connection, join_transaction_mode='create_savepoint', expire_on_commit=False)
        monkeypatch.setattr(assessments, 'get_session_factory', lambda: factory)
        monkeypatch.setattr(assessment_worker, 'get_session_factory', lambda: factory)
        heartbeat_id = 'test-worker-' + uuid4().hex
        with factory() as session, session.begin():
            session.add(AssessmentWorkerState(worker_id=heartbeat_id, last_seen=datetime.now(timezone.utc),
                                             busy=False, private_repositories=False))
        # PostgreSQL disallows SET TRANSACTION inside a savepoint. These API
        # probes share the outer rollback; the real read-only entry point is
        # exercised separately below against an independent transaction.
        def read_dependency():
            with factory() as session, session.begin():
                yield session
        app.dependency_overrides[assessments.assessment_read_session] = read_dependency
        try:
            with TestClient(app) as client:
                yield SimpleNamespace(client=client, connection=connection, engine=engine, factory=factory,
                                      heartbeat_id=heartbeat_id)
        finally:
            app.dependency_overrides.pop(assessments.assessment_read_session, None)
            outer.rollback()
    engine.dispose()


def seed_job(database, *, status='queued', created_at=None, owner=None):
    identifier = 'scan-' + uuid4().hex[:24]
    with database.factory() as session, session.begin():
        row = RepositoryAssessment(assessment_id=identifier, repository_url=TARGET['repository_url'] + '.git',
                                   ref='master', status=status, progress={}, summary={}, worker_id=owner)
        if created_at is not None:
            row.created_at = created_at
        if status == 'running':
            row.started_at = datetime.now(timezone.utc)
        session.add(row)
    return identifier


def controlled_report(*, decision='review', status='completed', sbom=True):
    inventory = {'sbom': {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []}} if sbom else {}
    return {'scope': 'repository_snapshot', 'status': status, 'decision': decision,
            'commit': 'a' * 40, 'summary': {'total': 1, 'counts': {'MEDIUM': 1}},
            'findings': [{'id': 'controlled-example', 'title': 'Unicode caf\u00e9', 'severity': 'MEDIUM'}],
            'coverage': ['Controlled lifecycle fixture; no real scan executed.'], 'stages': [],
            'errors': [], 'inventory': inventory}


def finish_job(database, *, report=None, corrupt_hash=False):
    identifier = seed_job(database, status='running')
    with database.factory() as session, session.begin():
        row = session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id == identifier))
        assessment_worker.finalize(session, row, report if report is not None else controlled_report())
        if corrupt_hash:
            row.report_sha256 = '0' * 64
    return identifier


def worker():
    return assessment_worker.AssessmentWorker(BoundedSemaphore(1), Event())


def test_submit_is_durable_queued_and_audited(assessment_db):
    response = assessment_db.client.post(BASE, headers=KEY, json=TARGET)
    assert response.status_code == 202
    payload = response.json()
    assert payload['status'] == 'queued' and payload['integrity'] == 'not_finalized'
    assert payload['repository_url'] == 'https://github.com/octocat/Hello-World.git'
    assert payload['ref'] == 'master' and payload['report_sha256'] is None
    row = assessment_db.connection.execute(select(RepositoryAssessment.status).where(
        RepositoryAssessment.assessment_id == payload['assessment_id'])).scalar_one()
    assert row == 'queued'
    events = assessment_db.connection.execute(select(AuditEvent.details).where(AuditEvent.event_type == 'assessment.queued')).scalars().all()
    assert any(event['assessment_id'] == payload['assessment_id'] for event in events)


@pytest.mark.parametrize('body', [
    {'repository_url': 'http://github.com/octocat/Hello-World'},
    {'repository_url': 'https://github.com.evil.invalid/octocat/Hello-World'},
    {'repository_url': 'https://user:secret@github.com/octocat/Hello-World'},
    {'repository_url': 'https://github.com/octocat/Hello-World/tree/main'},
    {'repository_url': 'https://github.com/octocat/Hello-World?token=secret'},
    {**TARGET, 'ref': '--upload-pack=evil'},
    {**TARGET, 'ref': '../main'},
    {**TARGET, 'command': 'arbitrary command'},
])
def test_invalid_targets_and_caller_commands_are_rejected(assessment_db, body):
    assert assessment_db.client.post(BASE, headers=KEY, json=body).status_code == 422
    assert assessment_db.connection.scalar(select(text('count(*)')).select_from(RepositoryAssessment)) == 0


@pytest.mark.parametrize('headers', [KEY, READ])
def test_api_key_and_read_only_token_can_read_without_submitting(assessment_db, headers):
    identifier = seed_job(assessment_db)
    assert assessment_db.client.get(BASE, headers=headers).status_code == 200
    assert assessment_db.client.get(BASE + '/' + identifier, headers=headers).status_code == 200
    capability = assessment_db.client.get(BASE + '/capabilities', headers=headers).json()
    assert capability['available'] is True and capability['worker_status'] == 'ready'
    assert capability['release_authorization'] is False
    assert assessment_db.client.post(BASE, headers=READ, json=TARGET).status_code == 401


def test_stale_worker_heartbeat_prevents_submission(assessment_db):
    with assessment_db.factory() as session, session.begin():
        state = session.get(AssessmentWorkerState, assessment_db.heartbeat_id)
        state.last_seen = datetime.now(timezone.utc) - timedelta(seconds=90)
    capabilities = assessment_db.client.get(BASE + '/capabilities', headers=KEY).json()
    assert capabilities['available'] is False and capabilities['worker_status'] == 'offline'
    response = assessment_db.client.post(BASE, headers=KEY, json=TARGET)
    assert response.status_code == 503 and 'worker is offline' in response.json()['detail']


def test_busy_worker_reports_private_capability_and_accepts_queued_job(assessment_db):
    with assessment_db.factory() as session, session.begin():
        state = session.get(AssessmentWorkerState, assessment_db.heartbeat_id)
        state.busy = True
        state.private_repositories = True
    capabilities = assessment_db.client.get(BASE + '/capabilities', headers=KEY).json()
    assert capabilities['worker_status'] == 'busy' and capabilities['private_repositories'] is True
    assert assessment_db.client.post(BASE, headers=KEY, json=TARGET).status_code == 202


def test_queue_bound_counts_active_jobs_but_not_terminal_reports(assessment_db):
    for _ in range(3):
        finish_job(assessment_db)
    for _ in range(9):
        seed_job(assessment_db)
    seed_job(assessment_db, status='running')
    response = assessment_db.client.post(BASE, headers=KEY, json=TARGET)
    assert response.status_code == 429 and response.headers['retry-after'] == '30'
    assert 'queue is full' in response.json()['detail']


def test_history_cursor_paginates_equal_timestamps_without_duplicate_payloads(assessment_db):
    now = datetime.now(timezone.utc)
    identifiers = {seed_job(assessment_db, created_at=now) for _ in range(4)}
    first = assessment_db.client.get(BASE + '?limit=2', headers=READ).json()
    assert len(first['items']) == 2 and first['next_cursor']
    assert all('report_payload' not in item for item in first['items'])
    second = assessment_db.client.get(BASE + '?limit=2&cursor=' + first['next_cursor'], headers=READ).json()
    assert {item['assessment_id'] for item in first['items'] + second['items']} == identifiers
    assert second['next_cursor'] is None


@pytest.mark.parametrize('suffix', ['?limit=0', '?limit=51', '?cursor=not-a-cursor'])
def test_history_rejects_invalid_pagination(assessment_db, suffix):
    assert assessment_db.client.get(BASE + suffix, headers=KEY).status_code == 422


def test_finalized_detail_json_download_and_sbom_have_independent_integrity(assessment_db):
    report = controlled_report()
    identifier = finish_job(assessment_db, report=report)
    expected = hashlib.sha256(json.dumps(report, sort_keys=True, separators=(',', ':'),
                                       ensure_ascii=False, allow_nan=False).encode('utf-8')).hexdigest()
    detail = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
    assert detail['status'] == 'completed' and detail['decision'] == 'review'
    assert detail['integrity'] == 'verified' and detail['report_sha256'] == expected
    assert detail['report_payload'] == report and detail['commit'] == 'a' * 40
    download = assessment_db.client.get(BASE + '/' + identifier + '/report', headers=READ)
    assert download.status_code == 200 and download.json()['report_payload'] == report
    assert download.headers['content-disposition'] == f'attachment; filename="{identifier}.json"'
    sbom = assessment_db.client.get(BASE + '/' + identifier + '/sbom', headers=READ)
    assert sbom.status_code == 200 and sbom.json() == report['inventory']['sbom']
    assert sbom.headers['content-disposition'].endswith(f'"{identifier}.cdx.json"')


def test_pending_and_absent_reports_are_not_downloadable(assessment_db):
    identifier = seed_job(assessment_db)
    assert assessment_db.client.get(BASE + '/' + identifier + '/report', headers=KEY).status_code == 409
    assert assessment_db.client.get(BASE + '/' + identifier + '/sbom', headers=KEY).status_code == 404
    for unknown in ('not-an-assessment', 'scan-' + 'f' * 24):
        assert assessment_db.client.get(BASE + '/' + unknown, headers=KEY).status_code == 404
    completed = finish_job(assessment_db, report=controlled_report(sbom=False))
    assert assessment_db.client.get(BASE + '/' + completed + '/sbom', headers=READ).status_code == 404


@pytest.mark.parametrize('suffix', ['', '/report', '/sbom'])
def test_corrupt_stored_digest_fails_closed_for_detail_and_exports(assessment_db, suffix):
    identifier = finish_job(assessment_db, corrupt_hash=True)
    response = assessment_db.client.get(BASE + '/' + identifier + suffix, headers=READ)
    assert response.status_code == 503 and 'integrity check' in response.json()['detail']


@pytest.mark.parametrize('statement', [
    "UPDATE repository_assessments SET progress='{}'::jsonb WHERE assessment_id=:id",
    "UPDATE repository_assessments SET status='running' WHERE assessment_id=:id",
    'DELETE FROM repository_assessments WHERE assessment_id=:id',
    'TRUNCATE repository_assessments',
])
def test_database_rejects_terminal_mutation_and_truncation(assessment_db, statement):
    identifier = finish_job(assessment_db)
    with pytest.raises(DBAPIError):
        with assessment_db.connection.begin_nested():
            assessment_db.connection.execute(text(statement), {'id': identifier})


@pytest.mark.parametrize('change', ["repository_url='https://github.com/other/repo.git'", "ref='other'", "status='completed'"])
def test_database_protects_request_identity_and_lifecycle(assessment_db, change):
    identifier = seed_job(assessment_db)
    with pytest.raises(DBAPIError):
        with assessment_db.connection.begin_nested():
            assessment_db.connection.execute(text(f'UPDATE repository_assessments SET {change} WHERE assessment_id=:id'), {'id': identifier})


def test_competing_worker_claims_own_distinct_jobs_in_queue_order(assessment_db):
    first = seed_job(assessment_db, created_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    second = seed_job(assessment_db)
    one, two = worker(), worker()
    assert one.claim()[0] == first
    assert two.claim()[0] == second
    assert one.claim() is None and two.claim() is None
    owners = dict(assessment_db.connection.execute(select(RepositoryAssessment.assessment_id,
                                                         RepositoryAssessment.worker_id)).all())
    assert owners == {first: one.identity, second: two.identity}


def test_postgresql_worker_lease_excludes_another_controller(assessment_db):
    # Real independent PostgreSQL connections exercise the lease used by run().
    with assessment_db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as first, \
         assessment_db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as second:
        assert first.scalar(text('SELECT pg_try_advisory_lock(733002)')) is True
        try:
            assert second.scalar(text('SELECT pg_try_advisory_lock(733002)')) is False
        finally:
            first.execute(text('SELECT pg_advisory_unlock(733002)'))
        assert second.scalar(text('SELECT pg_try_advisory_lock(733002)')) is True
        second.execute(text('SELECT pg_advisory_unlock(733002)'))


def test_worker_recovery_finalizes_interrupted_jobs_without_replaying_them(assessment_db):
    interrupted = {seed_job(assessment_db, status='running', owner='previous-worker') for _ in range(2)}
    pending = seed_job(assessment_db)
    worker().recover()
    for identifier in interrupted:
        payload = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
        assert payload['status'] == 'failed' and payload['decision'] == 'incomplete'
        assert payload['integrity'] == 'verified' and 'restarted' in payload['errors'][0]
    assert assessment_db.client.get(BASE + '/' + pending, headers=KEY).json()['status'] == 'queued'
    assert assessment_db.connection.scalar(select(text('count(*)')).select_from(AuditEvent).where(
        AuditEvent.event_type == 'assessment.finished')) == 2


def test_worker_progress_is_bounded_owned_and_does_not_edit_terminal_result(assessment_db):
    identifier = seed_job(assessment_db)
    owner = worker()
    owner.claim()
    owner.progress(identifier, {'stage': 'scanning', 'message': 'x' * 1000, 'private_field': 'must not persist'})
    progress = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()['progress']
    assert progress == {'stage': 'scanning', 'message': 'x' * 500}
    worker().progress(identifier, {'stage': 'wrong-worker'})
    assert assessment_db.client.get(BASE + '/' + identifier, headers=KEY).json()['progress'] == progress
    with assessment_db.factory() as session, session.begin():
        row = session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id == identifier))
        assessment_worker.finalize(session, row, controlled_report())
    owner.progress(identifier, {'stage': 'late update'})
    assert assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()['progress']['stage'] == 'finished'


def test_worker_process_finalizes_scanner_output_with_summary_and_audit(assessment_db, monkeypatch):
    from app.services import github_assessment
    identifier = seed_job(assessment_db)
    owner = worker()
    def scan(url, ref, progress):
        assert url == TARGET['repository_url'] + '.git' and ref == 'master'
        progress({'stage': 'secrets', 'message': 'Controlled lifecycle fixture'})
        return controlled_report(decision='blocked', status='partial')
    monkeypatch.setattr(github_assessment, 'assess_github_repository', scan)
    owner.process(owner.claim())
    result = assessment_db.client.get(BASE + '/' + identifier, headers=KEY).json()
    assert result['status'] == 'partial' and result['summary']['decision'] == 'blocked'
    assert result['summary']['total'] == 1 and result['integrity'] == 'verified'
    events = assessment_db.connection.execute(select(AuditEvent.details).where(
        AuditEvent.event_type == 'assessment.finished')).scalars().all()
    assert len(events) == 1 and events[0]['assessment_id'] == identifier
    assert events[0]['report_sha256'] == result['report_sha256']


def test_worker_scanner_failure_is_sanitized_persisted_and_not_passing(assessment_db, monkeypatch):
    from app.services import github_assessment
    identifier = seed_job(assessment_db)
    owner = worker()
    def broken(*args, **kwargs):
        raise RuntimeError('private token and database password')
    monkeypatch.setattr(github_assessment, 'assess_github_repository', broken)
    owner.process(owner.claim())
    result = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
    assert result['status'] == 'failed' and result['decision'] == 'incomplete'
    assert result['integrity'] == 'verified'
    assert 'password' not in json.dumps(result) and 'private token' not in json.dumps(result)


@pytest.mark.parametrize('report', [None, {}, {'status': 'unexpected'}])
def test_invalid_scanner_result_cannot_finalize_as_success(assessment_db, report):
    identifier = seed_job(assessment_db, status='running')
    with assessment_db.factory() as session, session.begin():
        row = session.scalar(select(RepositoryAssessment).where(RepositoryAssessment.assessment_id == identifier))
        assessment_worker.finalize(session, row, report)
    result = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
    assert result['status'] == 'failed' and result['decision'] == 'incomplete'
    assert result['integrity'] == 'verified'


def test_oversized_scanner_report_is_replaced_with_bounded_failure(assessment_db):
    report = controlled_report()
    report['padding'] = 'x' * (8 * 1024 * 1024)
    identifier = finish_job(assessment_db, report=report)
    result = assessment_db.client.get(BASE + '/' + identifier, headers=KEY).json()
    assert result['status'] == 'failed' and result['decision'] == 'incomplete'
    assert 'size was exceeded' in result['errors'][0] and 'padding' not in result['report_payload']


def test_read_endpoint_transaction_is_read_only_repeatable_and_bounded(monkeypatch):
    url = os.environ.get('SECURESPHERE_TEST_DATABASE_URL')
    if not url:
        pytest.skip('Fresh migrated disposable PostgreSQL required')
    engine = create_engine(url)
    monkeypatch.setattr(assessments, 'get_session_factory', lambda: lambda: Session(engine))
    dependency = assessments.assessment_read_session()
    try:
        session = next(dependency)
        assert session.scalar(text('SHOW transaction_read_only')) == 'on'
        assert session.scalar(text('SHOW transaction_isolation')) == 'repeatable read'
        assert session.scalar(text('SHOW statement_timeout')) == '5s'
        with pytest.raises(DBAPIError):
            session.execute(text("INSERT INTO assessment_worker_state (worker_id,last_seen,busy,private_repositories) "
                                 "VALUES ('must-not-write',now(),false,false)"))
    finally:
        dependency.close()
        engine.dispose()


@pytest.mark.parametrize('invalid_value', [float('nan'), {'not-json-serializable'}])
def test_nonfinite_or_nonjson_scanner_values_finalize_as_failure(assessment_db, invalid_value):
    report = controlled_report()
    report['invalid_value'] = invalid_value
    identifier = finish_job(assessment_db, report=report)
    result = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
    assert result['status'] == 'failed' and result['decision'] == 'incomplete'
    assert result['integrity'] == 'verified' and 'invalid report' in result['errors'][0]
    assert 'invalid_value' not in result['report_payload']


def test_malformed_scanner_summary_cannot_crash_finalization(assessment_db):
    report = controlled_report()
    report['summary'] = ['invalid summary shape']
    identifier = finish_job(assessment_db, report=report)
    result = assessment_db.client.get(BASE + '/' + identifier, headers=READ).json()
    assert result['status'] == 'completed' and result['integrity'] == 'verified'
    assert result['summary'] == {'decision': 'review'}

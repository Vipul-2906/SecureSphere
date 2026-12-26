"""Tenant boundaries and lease transitions for the hosted assessment API."""

import base64
from datetime import UTC, datetime, timedelta
import json
import os
import time
import uuid
from threading import Event

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.db.hosted import HostedAssessment, HostedMember, HostedOrganization, HostedWorker
from app.hosted import PREFIX, create_app
from app.hosted_settings import HostedSettings
from app import hosted_worker


CONFIG = HostedSettings('https://scan.example.test', 'https://id.example.test', 'securesphere',
                        'private-ingress', 'private-worker', organization_queue_limit=2, daily_limit=3)
WORKER = {'Authorization': 'Bearer ' + CONFIG.worker_secret}
TARGET = {'repository_url': 'https://github.com/octocat/Hello-World', 'ref': 'main'}


def headers(user='alice', **changes):
    # Inject the gateway output. Signature verification belongs to OAuth2 Proxy.
    claims = {'iss': CONFIG.issuer, 'aud': CONFIG.audience, 'sub': user,
              'exp': int(time.time()) + 3600, **changes}
    token = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    return {'Authorization': f'Bearer header.{token}.signed-at-ingress',
            'X-SecureSphere-Ingress': CONFIG.ingress_secret, 'Origin': CONFIG.origin}


@pytest.fixture(params=['sqlite', 'postgresql'])
def hosted(request):
    if request.param == 'postgresql':
        url = os.environ.get('SECURESPHERE_TEST_DATABASE_URL')
        if not url:
            pytest.skip('Fresh migrated disposable PostgreSQL required')
        engine = create_engine(url)
        connection = engine.connect()
        outer = connection.begin()
        factory = sessionmaker(bind=connection, expire_on_commit=False, join_transaction_mode='create_savepoint')
    else:
        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        Base.metadata.create_all(engine, tables=[cls.__table__ for cls in
                                                 (HostedOrganization, HostedMember, HostedAssessment, HostedWorker)])
        factory = sessionmaker(engine, expire_on_commit=False)
        outer = connection = None
    try:
        with factory() as db, db.begin():
            for organization in ('one', 'two'):
                db.add(HostedOrganization(id=organization, name=organization.title()))
            db.flush()
            db.add_all([HostedMember(subject=user, organization_id=org, role=role) for user, org, role in
                        (('alice', 'one', 'member'), ('bob', 'two', 'member'), ('reader', 'one', 'viewer'))])
        with TestClient(create_app(CONFIG, factory)) as client:
            yield client, factory
    finally:
        if outer is not None:
            outer.rollback()
            connection.close()
        engine.dispose()


def claim(client):
    response = client.post('/_workers/claim', headers=WORKER, json={'worker': 'test-' + uuid.uuid4().hex})
    assert response.status_code == 200, response.text
    return response.json()['job']


def submit(client, user='alice'):
    response = client.post(PREFIX, headers=headers(user), json=TARGET)
    assert response.status_code == 202, response.text
    return response.json()['assessment_id']


def report():
    return {**TARGET, 'scope': 'repository_snapshot', 'status': 'completed', 'decision': 'no_findings',
            'repository_url': TARGET['repository_url'] + '.git',
            'commit': '1' * 40, 'summary': {'total': 0}, 'findings': [],
            'inventory': {'sbom': {'bomFormat': 'CycloneDX', 'components': []}}}


def complete(client, identifier, lease, result):
    return client.post(f'/_workers/{identifier}/complete', headers=WORKER,
                       json={'lease_id': lease, 'report': result})


def expire(factory, identifier):
    with factory() as db, db.begin():
        db.scalar(select(HostedAssessment).where(HostedAssessment.assessment_id == identifier)).lease_expires_at = (
            datetime.now(UTC) - timedelta(seconds=1))


def test_independent_organizations_and_read_only_member(hosted):
    client, _ = hosted
    assert claim(client) is None
    identifier = submit(client)
    other = submit(client, 'bob')
    job = claim(client)
    assert job['assessment_id'] == identifier
    assert complete(client, identifier, job['lease_id'], report()).status_code == 204
    for endpoint in ('', '/report', '/sbom'):
        path = f'{PREFIX}/{identifier}{endpoint}'
        assert client.get(path, headers=headers('bob')).status_code == 404
        assert client.get(path, headers=headers('reader')).status_code == 200
    assert [row['assessment_id'] for row in client.get(PREFIX, headers=headers('bob')).json()['items']] == [other]
    assert client.post(PREFIX, headers=headers('reader'), json=TARGET).status_code == 403
    html = client.get('/scan/', headers=headers())
    assert html.status_code == 200 and 'securesphere-hosted' in html.text and '/scan/assets/' in html.text
    assert client.get('/dashboard/', headers=headers()).status_code == 404
    assert client.get('/api/v1/reporting/summary', headers=headers()).status_code == 404


def test_demo_visitors_can_only_read_the_fixed_sample(hosted):
    client, _ = hosted
    assert client.get('/', follow_redirects=False).headers['Location'] == '/demo/'
    assert client.get('/demo/').status_code == 401
    assert client.get('/api/v1/demo/report').status_code == 401
    assert claim(client) is None
    saved_id = submit(client)
    job = claim(client)
    assert complete(client, saved_id, job['lease_id'], report()).status_code == 204

    visitor = headers('demo-visitor')
    demo_page = client.get('/demo/', headers=visitor)
    assert demo_page.status_code == 200 and 'securesphere-demo' in demo_page.text
    sample = client.get('/api/v1/demo/report', headers=visitor, params={'assessment_id': saved_id})
    assert sample.status_code == 200 and sample.headers['Cache-Control'] == 'no-store'
    assert (sample.json()['assessment_id'], sample.json()['sample']) == ('demo-sample', True)
    assert saved_id not in sample.text and TARGET['repository_url'] not in sample.text

    for path in (PREFIX, f'{PREFIX}/{saved_id}', f'{PREFIX}/{saved_id}/report', f'{PREFIX}/{saved_id}/sbom'):
        assert client.get(path, headers=visitor).status_code == 403
        assert client.get(path, headers=headers()).status_code == 200
    assert client.post(PREFIX, headers=visitor, json=TARGET).status_code == 403


def test_rejects_untrusted_identity_origin_and_worker_credentials(hosted):
    client, _ = hosted
    for auth in ({}, {'Authorization': headers()['Authorization']}, headers(exp=0), headers(aud='different'),
                 headers(iss='https://wrong.example.test')):
        assert client.get(PREFIX, headers=auth).status_code == 401
    assert client.get(PREFIX, headers=headers('unknown')).status_code == 403
    bad_origin = {**headers(), 'Origin': 'https://wrong.example.test'}
    assert client.post(PREFIX, headers=bad_origin, json=TARGET).status_code == 403
    assert client.post('/_workers/claim', headers=headers(), json={'worker': 'test'}).status_code == 401
    assert client.post(PREFIX, headers=WORKER, json=TARGET).status_code == 401
    assert client.get('/ready').status_code == 503
    assert client.post(PREFIX, headers=headers(), json=TARGET).status_code == 503


def test_recovery_fences_previous_worker_and_completion_is_idempotent(hosted):
    client, factory = hosted
    claim(client)
    identifier = submit(client)
    first = claim(client)
    expire(factory, identifier)
    second = claim(client)
    assert first['assessment_id'] == second['assessment_id'] == identifier
    assert first['lease_id'] != second['lease_id']
    assert complete(client, identifier, first['lease_id'], report()).status_code == 409
    assert complete(client, identifier, second['lease_id'], {**report(), 'ref': 'wrong'}).status_code == 422
    assert complete(client, identifier, second['lease_id'], report()).status_code == 204
    assert complete(client, identifier, second['lease_id'], report()).status_code == 204
    assert complete(client, identifier, second['lease_id'], {**report(), 'commit': '2' * 40}).status_code == 409
    result = client.get(f'{PREFIX}/{identifier}', headers=headers()).json()
    assert (result['commit'], result['integrity']) == ('1' * 40, 'verified')


def test_quota_and_exhausted_job(hosted):
    client, factory = hosted
    claim(client)
    identifier = submit(client)
    submit(client)
    assert client.post(PREFIX, headers=headers(), json=TARGET).status_code == 429
    assert claim(client)['assessment_id'] == identifier
    expire(factory, identifier)
    assert claim(client)['assessment_id'] == identifier
    expire(factory, identifier)
    assert claim(client) is None
    assert client.get(f'{PREFIX}/{identifier}', headers=headers()).json()['status'] == 'failed'
    submit(client)
    remaining = claim(client)
    assert complete(client, remaining['assessment_id'], remaining['lease_id'], report()).status_code == 204
    assert client.post(PREFIX, headers=headers(), json=TARGET).status_code == 429


def test_worker_completes_job_through_broker(hosted, monkeypatch):
    client, _ = hosted
    claim(client)
    identifier = submit(client)
    job = claim(client)
    worker = hosted_worker.Worker.__new__(hosted_worker.Worker)
    worker.stop = Event()
    monkeypatch.setattr(hosted_worker, 'assess_github_repository', lambda **target: {**report(), **target})

    def request(route, payload):
        response = client.post('/_workers/' + route, headers=WORKER, json=payload)
        assert response.status_code == 204, response.text

    monkeypatch.setattr(worker, 'request', request)
    worker.process(job)
    assert client.get(f'{PREFIX}/{identifier}', headers=headers()).json()['status'] == 'completed'

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock

from fastapi.testclient import TestClient
import pytest

from app import runner
from app.main import app as api
from app.db.dependencies import get_db_session
from app.services import runner_client

TOKEN = 'runner-token-' + 'r' * 40
RESULT = {'pipeline_run_id': 'run-' + 'a'*12, 'status': 'completed', 'policy_decision': 'allow', 'evidence': []}


@pytest.mark.parametrize('state', ['disabled', 'starting', 'ready'])
def test_health_distinguishes_controller_liveness_from_assessment_readiness(monkeypatch, state):
    from app import assessment_worker
    ready=Event()
    if state=='ready':ready.set()
    worker=Mock(ready=ready)
    start=Mock(return_value=worker)
    monkeypatch.setattr(assessment_worker,'start_assessment_worker',start)
    monkeypatch.setenv('SECURESPHERE_ASSESSMENTS_ENABLED','false' if state=='disabled' else 'true')
    with TestClient(runner.app) as client:
        assert client.get('/health').json()['assessment_worker']==state
    assert start.call_count==(0 if state=='disabled' else 1)
    assert worker.close.call_count==(0 if state=='disabled' else 1)


@pytest.fixture
def credentials(tmp_path, monkeypatch):
    token = tmp_path / 'token.txt'; token.write_text(TOKEN)
    monkeypatch.setenv('SECURESPHERE_RUNNER_TOKEN_FILE', str(token))
    return {'Authorization': 'Bearer ' + TOKEN}


@pytest.mark.parametrize('headers', [{}, {'Authorization':'Bearer incorrect'}])
def test_runner_rejects_missing_or_wrong_credential(credentials, headers):
    with TestClient(runner.app) as client:
        assert client.post('/verify', headers=headers).status_code == 401


def test_runner_rejects_request_profiles(credentials, monkeypatch):
    execute = Mock(); monkeypatch.setattr(runner, 'execute_pipeline', execute)
    with TestClient(runner.app) as client:
        assert client.post('/verify', headers=credentials, json={'image':'untrusted'}).status_code == 422
        assert client.post('/verify', headers=credentials, json={}).status_code == 422
    execute.assert_not_called()


def test_runner_failures_do_not_expose_secrets_or_leave_slot_busy(credentials, monkeypatch):
    execute = Mock(side_effect=RuntimeError('private password and signing key'))
    monkeypatch.setattr(runner, 'execute_pipeline', execute)
    with TestClient(runner.app) as client:
        response = client.post('/verify', headers=credentials)
        assert response.status_code == 503 and 'private' not in response.text
        execute.side_effect = None; execute.return_value = RESULT
        response = client.post('/verify', headers=credentials)
        assert response.status_code == 200 and response.json() == RESULT


def test_runner_serializes_builds_without_queuing_duplicate_work(credentials, monkeypatch):
    started, release = Event(), Event()
    def execute():
        started.set(); assert release.wait(10); return RESULT
    monkeypatch.setattr(runner, 'execute_pipeline', execute)
    with TestClient(runner.app) as client, ThreadPoolExecutor(1) as pool:
        first = pool.submit(client.post, '/verify', headers=credentials)
        try:
            assert started.wait(5)
            assert client.get('/health').json()['busy'] is True
            assert client.post('/verify', headers=credentials).status_code == 409
        finally: release.set()
        assert first.result().status_code == 200
        assert client.get('/health').json()['busy'] is False


@pytest.mark.parametrize('stage', ['BUILD','SIGNING','CONTAINER','POLICY'])
def test_full_runner_cannot_silently_disable_a_required_stage(monkeypatch, stage):
    for name in ('BUILD','SIGNING','CONTAINER','POLICY'): monkeypatch.setenv(f'SECURESPHERE_{name}_ENABLED','true')
    monkeypatch.setenv(f'SECURESPHERE_{stage}_ENABLED','false')
    with pytest.raises(ValueError): runner.execute_pipeline()


@pytest.fixture
def proxy_config(credentials, tmp_path, monkeypatch):
    monkeypatch.setenv('SECURESPHERE_RUNNER_URL','https://runner:8445')
    for name in ('CA','CERT','KEY'):
        path=tmp_path/(name+'.pem');path.write_text('controlled test certificate')
        monkeypatch.setenv(f'SECURESPHERE_RUNNER_{name}_FILE',str(path))
    context=Mock();monkeypatch.setattr(runner_client.ssl,'create_default_context',Mock(return_value=context))
    response=Mock(status=200)
    import json
    response.read.return_value=json.dumps(RESULT).encode()
    connection=Mock();connection.getresponse.return_value=response
    factory=Mock(return_value=connection);monkeypatch.setattr(runner_client.http.client,'HTTPSConnection',factory)
    return context,connection,response,factory


def test_proxy_uses_mtls_fixed_path_empty_body_and_no_retry(proxy_config):
    context,connection,_,factory=proxy_config
    assert runner_client.verify_with_runner()==RESULT
    context.load_cert_chain.assert_called_once()
    assert factory.call_args.args==('runner',8445)
    assert factory.call_args.kwargs['context'] is context
    connection.request.assert_called_once_with('POST','/verify',body=b'',headers={'Authorization':'Bearer '+TOKEN})
    connection.close.assert_called_once()


@pytest.mark.parametrize('url',['http://runner:8445','https://user:password@runner','https://runner/other','https://runner/?x=1','https://runner/#fragment'])
def test_proxy_rejects_insecure_or_redirecting_configuration(proxy_config,monkeypatch,url):
    monkeypatch.setenv('SECURESPHERE_RUNNER_URL',url)
    with pytest.raises(runner_client.RunnerUnavailable):runner_client.verify_with_runner()
    proxy_config[3].assert_not_called()


@pytest.mark.parametrize('status',[301,302,401,500,503,409])
def test_proxy_never_follows_redirects_or_retries_failures(proxy_config,status):
    proxy_config[2].status=status
    exception=runner_client.RunnerBusy if status==409 else runner_client.RunnerUnavailable
    with pytest.raises(exception):runner_client.verify_with_runner()
    assert proxy_config[1].request.call_count==1
    proxy_config[1].close.assert_called_once()


@pytest.mark.parametrize('body',[b'not json',b'{}',b'{"status":"allow"}',b'x'*(8*1024*1024+1)])
def test_proxy_rejects_invalid_or_unbounded_responses(proxy_config,body):
    proxy_config[2].read.return_value=body
    with pytest.raises(runner_client.RunnerUnavailable):runner_client.verify_with_runner()


@pytest.mark.parametrize('failure',[None,runner_client.RunnerBusy('busy'),runner_client.RunnerUnavailable('unavailable')])
def test_api_delegates_to_configured_runner_without_local_fallback(monkeypatch,failure):
    monkeypatch.setenv('SECURESPHERE_RUNNER_URL','https://runner:8445')
    call=Mock(return_value=RESULT,side_effect=failure)
    monkeypatch.setattr(runner_client,'verify_with_runner',call)
    api.dependency_overrides[get_db_session]=lambda:None
    try:
        with TestClient(api,headers={'X-API-Key':'test-api-key'}) as client:
            response=client.post('/api/v1/pipeline/verify')
        assert response.status_code==(409 if isinstance(failure,runner_client.RunnerBusy) else 503 if failure else 200)
        call.assert_called_once_with()
    finally:api.dependency_overrides.pop(get_db_session,None)

"""Local integration must never discover or mutate a neighbouring Compose stack.

Docker calls are replaced at the process boundary.  The hostile/legacy container
fixtures deliberately retain the original global API name and Compose identity.
"""
import importlib.util
import io
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
OWN_PROJECT = 'securesphere-integration'
OWN_API_ID = 'a' * 64
FOREIGN_API_ID = 'f' * 64


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def launcher():
    return load_module('securesphere_isolation_launcher_test', ROOT / 'deployment/local_stack.py')


def container(*, project=OWN_PROJECT, service='api', identifier=OWN_API_ID,
              name='/securesphere-integration-api-1', running=True, ports=None):
    return {
        'Id': identifier,
        'Name': name,
        'Config': {
            'Labels': {'com.docker.compose.project': project,
                       'com.docker.compose.service': service,
                       'com.docker.compose.oneoff': 'False'},
            'Env': ['SECURESPHERE_API_KEY=integration-api-token',
                    'SECURESPHERE_REPORTING_TOKEN=integration-reporting-token',
                    'SECURESPHERE_RUNNER_URL=https://runner:8445'],
        },
        'State': {'Running': running},
        'NetworkSettings': {
            'Ports': ports if ports is not None else {'8000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '18000'}]},
            'Networks': {OWN_PROJECT + '_default': {'IPAddress': '172.29.0.4', 'NetworkID': 'e' * 64}},
        },
    }


@pytest.fixture
def state(tmp_path):
    directory = tmp_path / 'private-integration'
    directory.mkdir()
    (directory / 'settings.json').write_text(json.dumps({
        'project': OWN_PROJECT, 'version': '1.0.0', 'profile': 'assessment',
        'monitoring': True, 'api_port': 18000,
    }), encoding='utf-8')
    (directory / 'compose.local.json').write_text('{"services":{}}', encoding='utf-8')
    return directory


def test_base_compose_has_dedicated_identity_ports_and_no_fixed_container_name():
    document = yaml.safe_load((ROOT / 'compose.yaml').read_text(encoding='utf-8'))
    assert document['name'] == OWN_PROJECT
    assert all('container_name' not in service for service in document['services'].values())
    assert document['services']['api']['ports'] == ['127.0.0.1:18000:8000']
    assert all(not value.get('external') and 'name' not in value
               for value in document.get('volumes', {}).values() if value)


def test_monitoring_ports_cannot_claim_existing_stack_bindings():
    document = yaml.safe_load((ROOT / 'compose.monitoring.yaml').read_text(encoding='utf-8'))
    assert document['services']['prometheus']['ports'] == ['127.0.0.1:19090:9090']
    assert document['services']['grafana']['ports'] == ['127.0.0.1:13000:3000']
    assert all('container_name' not in service for service in document['services'].values())


def discovery_command(launcher, monkeypatch, candidates, inspected):
    calls = []

    def execute(arguments, **kwargs):
        arguments = list(map(str, arguments))
        calls.append(arguments)
        if arguments[:2] == ['docker', 'ps']:
            filters = [arguments[index + 1] for index, value in enumerate(arguments) if value == '--filter']
            assert 'label=com.docker.compose.project=' + OWN_PROJECT in filters
            assert 'label=com.docker.compose.service=api' in filters
            assert any('com.docker.compose.oneoff' in value and 'False' in value for value in filters)
            return '\n'.join(candidates)
        if arguments[:2] == ['docker', 'inspect']:
            assert arguments[2] in candidates
            return json.dumps([inspected])
        pytest.fail('Unexpected Docker operation during discovery: ' + ' '.join(arguments))

    monkeypatch.setattr(launcher, 'command', execute)
    return calls


def test_api_discovery_ignores_legacy_global_api_and_uses_compose_labels(launcher, monkeypatch):
    calls = discovery_command(launcher, monkeypatch, [OWN_API_ID], container())
    found, environment = launcher.api_env()
    assert found['Id'] == OWN_API_ID
    assert environment['SECURESPHERE_API_KEY'] == 'integration-api-token'
    assert all('securesphere-api' not in call for call in calls)
    assert any(call[:3] == ['docker', 'inspect', OWN_API_ID] for call in calls)


@pytest.mark.parametrize('project,service,oneoff', [
    ('securesphere', 'api', 'False'),
    (OWN_PROJECT, 'db', 'False'),
    (OWN_PROJECT, 'api', 'True'),
    ('', 'api', 'False'),
])
def test_discovered_id_is_revalidated_before_returning_credentials(launcher, monkeypatch, project, service, oneoff):
    discovered = container(project=project, service=service)
    discovered['Config']['Labels']['com.docker.compose.oneoff'] = oneoff
    discovery_command(launcher, monkeypatch, [OWN_API_ID], discovered)
    with pytest.raises(RuntimeError):
        launcher.api_env()


def test_inspected_container_id_must_match_full_discovered_id(launcher, monkeypatch):
    discovery_command(launcher, monkeypatch, [OWN_API_ID], container(identifier=FOREIGN_API_ID))
    with pytest.raises(RuntimeError):
        launcher.api_env()


@pytest.mark.parametrize('candidates', [[], [OWN_API_ID, FOREIGN_API_ID], ['short-id']])
def test_missing_ambiguous_or_invalid_identity_never_falls_back_to_global_name(launcher, monkeypatch, candidates):
    calls = discovery_command(launcher, monkeypatch, candidates, container())
    expected = launcher.IntegrationServiceNotFound if not candidates else RuntimeError
    with pytest.raises(expected):
        launcher.api_env()
    assert not any(call[:2] == ['docker', 'inspect'] for call in calls)


def test_docker_discovery_failure_is_not_treated_as_an_absent_stack(launcher, monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError('Docker is unavailable')
    monkeypatch.setattr(launcher, 'command', unavailable)
    with pytest.raises(RuntimeError, match='Docker is unavailable'):
        launcher.ensure_idle()


@pytest.mark.parametrize('method', ['compose', 'api_env', 'check_runner', 'ensure_idle', 'api_request'])
def test_poisoned_legacy_settings_fail_before_any_docker_or_http_operation(launcher, monkeypatch, state, method):
    (state / 'settings.json').write_text(json.dumps({'project': 'securesphere', 'api_port': 18000, 'monitoring': True}), encoding='utf-8')
    monkeypatch.setattr(launcher, 'command', lambda *a, **k: pytest.fail('Foreign state must fail before Docker'))
    monkeypatch.setattr(launcher.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('Foreign state must fail before HTTP'))
    monkeypatch.setattr(launcher.urllib.request, 'build_opener', lambda *a, **k: pytest.fail('Foreign state must fail before HTTP'))
    with pytest.raises((RuntimeError, ValueError)):
        if method == 'compose':
            launcher.compose(state, 'stop', 'api', 'db')
        elif method == 'api_request':
            launcher.api_request('/health', state=state)
        else:
            getattr(launcher, method)(state)


def test_compose_is_pinned_even_when_ambient_project_name_is_foreign(launcher, monkeypatch, state, rendered_config):
    monkeypatch.setenv('COMPOSE_PROJECT_NAME', 'securesphere')
    calls = []
    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        calls.append(call)
        return json.dumps(rendered_config) if call[-3:] == ['config', '--format', 'json'] else ''
    monkeypatch.setattr(launcher, 'command', execute)
    monkeypatch.setattr(launcher, 'preflight_resources', lambda config: None)
    launcher.base_compose('up', '-d', 'db', 'migrate')
    launcher.compose(state, 'stop', 'runner', 'api')
    assert len(calls) == 3
    for call in calls:
        assert call[:2] == ['docker', 'compose']
        assert call[call.index('--project-name') + 1] == OWN_PROJECT
        assert '--project-directory' in call
        assert str(ROOT / 'compose.yaml') in call
        assert 'securesphere' not in call
    assert calls[-1][-3:] == ['stop', 'runner', 'api']


def test_check_runner_executes_only_owned_api_id_and_checks_owned_runner(launcher, monkeypatch):
    discovered = []
    executed = []

    def owned(service):
        discovered.append(service)
        return container(service=service, identifier=OWN_API_ID if service == 'api' else 'b' * 64)

    def execute(arguments, **kwargs):
        executed.append(list(map(str, arguments)))
        return json.dumps({'busy': False, 'verification_stages': 0, 'assessment_worker': 'ready'})

    monkeypatch.setattr(launcher, 'service_container', owned)
    def shared(api, runner):
        assert api['Id'] == OWN_API_ID and runner['Id'] == 'b' * 64
        return OWN_PROJECT + '_default'
    monkeypatch.setattr(launcher, 'shared_network', shared)
    monkeypatch.setattr(launcher, 'command', execute)
    assert launcher.check_runner()['assessment_worker'] == 'ready'
    assert 'api' in discovered and 'runner' in discovered
    assert executed[0][:4] == ['docker', 'exec', '-i', OWN_API_ID]
    assert all('securesphere-api' not in call for call in executed)


def test_busy_owned_runner_prevents_restart_and_ownership_failures_propagate(launcher, monkeypatch):
    monkeypatch.setattr(launcher, 'api_env', lambda state=None: (container(), {'SECURESPHERE_RUNNER_URL': 'https://runner:8445'}))
    monkeypatch.setattr(launcher, 'check_runner', lambda state=None: {'busy': True})
    with pytest.raises(RuntimeError, match='active'):
        launcher.ensure_idle()
    monkeypatch.setattr(launcher, 'check_runner', lambda state=None: (_ for _ in ()).throw(RuntimeError('Wrong runner owner')))
    with pytest.raises(RuntimeError, match='Wrong runner owner'):
        launcher.ensure_idle()


def test_absent_own_api_is_idle_without_querying_legacy_api(launcher, monkeypatch):
    def missing(state=None):
        raise launcher.IntegrationServiceNotFound('No integration API')
    monkeypatch.setattr(launcher, 'api_env', missing)
    monkeypatch.setattr(launcher, 'check_runner', lambda *a, **k: pytest.fail('Must not check another project runner'))
    launcher.ensure_idle()


@pytest.mark.parametrize('reporting', [False, True])
def test_api_request_uses_owned_credentials_and_separate_host_port(launcher, monkeypatch, reporting):
    environment = {'SECURESPHERE_API_KEY': 'integration-api-token',
                   'SECURESPHERE_REPORTING_TOKEN': 'integration-reporting-token'}
    monkeypatch.setattr(launcher, 'api_env', lambda state=None: (container(), environment))
    requests = []

    def request(request, **kwargs):
        requests.append(request)
        return io.BytesIO(b'{"ok":true}')

    def opener(handler):
        assert handler.redirect_request(None, None, None, None, None, None) is None
        return SimpleNamespace(open=request)
    monkeypatch.setattr(launcher.urllib.request, 'build_opener', opener)
    assert launcher.api_request('/api/v1/example', method='POST', body={'run': 'safe'}, reporting=reporting) == {'ok': True}
    actual = requests[0]
    assert actual.full_url == 'http://127.0.0.1:18000/api/v1/example'
    assert json.loads(actual.data) == {'run': 'safe'}
    assert actual.get_header('Authorization' if reporting else 'X-api-key') == (
        'Bearer integration-reporting-token' if reporting else 'integration-api-token')


@pytest.mark.parametrize('ports', [
    {},
    {'8000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '8000'}]},
    {'8000/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '18000'}]},
    {'8000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '18000'},
                  {'HostIp': '127.0.0.1', 'HostPort': '8000'}]},
])
def test_api_request_never_sends_credentials_to_an_unverified_binding(launcher, monkeypatch, ports):
    monkeypatch.setattr(launcher, 'api_env', lambda state=None: (container(ports=ports), {'SECURESPHERE_API_KEY': 'do-not-send'}))
    monkeypatch.setattr(launcher.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('Credentials must never be sent'))
    monkeypatch.setattr(launcher.urllib.request, 'build_opener', lambda *a, **k: pytest.fail('Credentials must never be sent'))
    with pytest.raises(RuntimeError):
        launcher.api_request('/health')


@pytest.mark.parametrize('api_port', [None, 8000, '18000', 18001])
def test_legacy_or_ambiguous_port_settings_are_rejected(launcher, state, api_port):
    saved = {'project': OWN_PROJECT, 'monitoring': True}
    if api_port is not None:
        saved['api_port'] = api_port
    (state / 'settings.json').write_text(json.dumps(saved), encoding='utf-8')
    with pytest.raises((RuntimeError, ValueError)):
        launcher.read_settings(state)


def test_missing_own_settings_never_imports_an_existing_stack_identity(launcher, tmp_path):
    with pytest.raises((RuntimeError, ValueError, OSError)):
        launcher.read_settings(tmp_path / 'not-provisioned')


@pytest.fixture
def cluster_module(launcher, monkeypatch):
    monkeypatch.setitem(sys.modules, 'local_stack', launcher)
    return load_module('securesphere_isolation_cluster_test', ROOT / 'deployment/local_cluster.py')


def test_kind_and_registry_identity_and_host_port_are_dedicated(cluster_module):
    assert cluster_module.CLUSTER == OWN_PROJECT
    assert cluster_module.NODE == OWN_PROJECT + '-control-plane'
    assert cluster_module.REGISTRY == OWN_PROJECT + '-registry'
    assert cluster_module.PORT == 15010


@pytest.mark.parametrize('bad_owner', ['securesphere', '', None])
def test_database_network_must_be_owned_by_integration(launcher, monkeypatch, bad_owner):
    api = container()
    db = container(service='db', identifier='d' * 64)

    def execute(arguments, **kwargs):
        assert list(map(str, arguments))[:3] == ['docker', 'network', 'inspect']
        labels = {'com.docker.compose.network': 'default'}
        if bad_owner is not None:
            labels['com.docker.compose.project'] = bad_owner
        return json.dumps([{'Id': 'e' * 64, 'Name': OWN_PROJECT + '_default', 'Labels': labels}])

    monkeypatch.setattr(launcher, 'command', execute)
    with pytest.raises(RuntimeError):
        launcher.shared_network(api, db)


def test_owned_database_network_is_selected_without_assuming_container_names(launcher, monkeypatch):
    api = container()
    db = container(service='db', identifier='d' * 64, name='/manually-renamed-db')
    expected = OWN_PROJECT + '_default'
    monkeypatch.setattr(launcher, 'command', lambda *a, **k: json.dumps([{
        'Id': 'e' * 64, 'Name': expected, 'Labels': {'com.docker.compose.project': OWN_PROJECT,
                                   'com.docker.compose.network': 'default'},
    }]))
    assert launcher.shared_network(api, db) == expected


def test_foreign_database_identity_stops_cluster_before_registry_image_or_sql_mutations(cluster_module, monkeypatch, state):
    monkeypatch.setattr(cluster_module, 'api_env', lambda selected=None: (container(), {}))

    def select(service):
        assert service == 'db'
        raise RuntimeError('Foreign database ownership')

    monkeypatch.setattr(cluster_module, 'service_container', select)
    monkeypatch.setattr(cluster_module, 'command', lambda *a, **k: pytest.fail('No mutations before DB ownership validation'))
    monkeypatch.setattr(cluster_module, 'owned_container', lambda *a, **k: pytest.fail('Registry must not be touched yet'))
    monkeypatch.setattr(cluster_module, 'push', lambda *a, **k: pytest.fail('No image push before DB ownership validation'))
    with pytest.raises(RuntimeError, match='Foreign database ownership'):
        cluster_module.cluster(state)
    assert not (state / 'monitor-role.json').exists()


def test_foreign_network_stops_cluster_before_registry_image_or_sql_mutations(cluster_module, monkeypatch, state):
    monkeypatch.setattr(cluster_module, 'api_env', lambda selected=None: (container(), {}))
    monkeypatch.setattr(cluster_module, 'service_container', lambda service: container(service=service, identifier='d' * 64))
    monkeypatch.setattr(cluster_module, 'shared_network', lambda *a: (_ for _ in ()).throw(RuntimeError('Foreign network ownership')))
    monkeypatch.setattr(cluster_module, 'command', lambda *a, **k: pytest.fail('No mutations before network ownership validation'))
    monkeypatch.setattr(cluster_module, 'owned_container', lambda *a, **k: pytest.fail('Registry must not be touched yet'))
    monkeypatch.setattr(cluster_module, 'push', lambda *a, **k: pytest.fail('No image push before network ownership validation'))
    with pytest.raises(RuntimeError, match='Foreign network ownership'):
        cluster_module.cluster(state)


def test_monitor_role_sql_targets_discovered_owned_database_id(cluster_module, monkeypatch, state):
    database_id = 'd' * 64
    api = container()
    db = container(service='db', identifier=database_id, name='/unpredictable-integration-db-name')
    monkeypatch.setattr(cluster_module, 'api_env', lambda selected=None: (api, {}))
    monkeypatch.setattr(cluster_module, 'service_container', lambda service: db if service == 'db' else pytest.fail('Unexpected service'))
    monkeypatch.setattr(cluster_module, 'shared_network', lambda *a: OWN_PROJECT + '_default')
    monkeypatch.setattr(cluster_module, 'owned_container', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(cluster_module, 'optional_owned_container', lambda name: {'State': {'Running': True}})
    monkeypatch.setattr(cluster_module, 'image_id', lambda name: 'sha256:' + 'c' * 64)
    monkeypatch.setattr(cluster_module, 'push', lambda *a: 'localhost:15010/securesphere/control@sha256:' + 'c' * 64)
    calls = []

    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        calls.append((call, kwargs.get('input', '')))
        assert call[:4] == ['docker', 'exec', '-i', database_id]
        if 'CREATE ROLE' in kwargs.get('input', ''):
            raise RuntimeError('Owned SQL checkpoint')
        return '0'

    monkeypatch.setattr(cluster_module, 'command', execute)
    with pytest.raises(RuntimeError, match='Owned SQL checkpoint'):
        cluster_module.cluster(state)
    assert len(calls) == 2
    assert 'CREATE ROLE' in calls[1][1]
    assert all('securesphere-db-1' not in call and 'securesphere-api' not in call for call, _ in calls)


@pytest.mark.parametrize('action', ['up', 'up_assessment'])
def test_bootstrap_first_compose_call_is_already_pinned_before_database_creation(launcher, monkeypatch, state, tmp_path, action):
    project = tmp_path / 'checkout'
    project.mkdir()
    (project / '.env').write_text('SECURESPHERE_API_KEY=test-only\n', encoding='utf-8')
    monkeypatch.setattr(launcher, 'PROJECT', project)
    monkeypatch.setattr(launcher, 'initialize', lambda *a, **k: None)
    monkeypatch.setattr(launcher, 'ensure_idle', lambda *a, **k: None)
    monkeypatch.setenv('COMPOSE_PROJECT_NAME', 'securesphere')
    calls = []

    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        if call[0] == 'whoami':
            return 'test-operator'
        if call[0] == 'icacls':
            return ''
        calls.append(call)
        assert call[:2] == ['docker', 'compose']
        assert call[call.index('--project-name') + 1] == OWN_PROJECT
        assert 'securesphere' not in call
        raise RuntimeError('Pinned bootstrap checkpoint')

    monkeypatch.setattr(launcher, 'command', execute)
    with pytest.raises(RuntimeError, match='Pinned bootstrap checkpoint'):
        getattr(launcher, action)(state)
    assert len(calls) == 1


@pytest.fixture
def rendered_config():
    services = {
        'api': {'environment': {'SECURESPHERE_DATABASE_URL': 'postgresql+psycopg://securesphere_app:test@db:5432/securesphere'},
                'networks': {'default': None},
                'ports': [{'host_ip': '127.0.0.1', 'published': '18000', 'target': 8000, 'protocol': 'tcp'}]},
        'db': {'networks': {'default': None}, 'volumes': [{'type': 'volume', 'source': 'postgres-data', 'target': '/var/lib/postgresql/data'}]},
        'migrate': {'environment': {'SECURESPHERE_DATABASE_URL': 'postgresql+psycopg://postgres:test@db:5432/securesphere'},
                    'networks': {'default': None}},
    }
    return {'name': OWN_PROJECT, 'services': services,
            'networks': {'default': {'name': OWN_PROJECT + '_default'}},
            'volumes': {'postgres-data': {'name': OWN_PROJECT + '_postgres-data'}}}


def test_owned_rendered_compose_configuration_is_accepted(launcher, rendered_config):
    assert launcher.validate_compose_config(rendered_config) is rendered_config


@pytest.mark.parametrize('case', [
    'foreign_project', 'external_volume', 'legacy_volume', 'external_network',
    'legacy_network', 'fixed_api_name', 'shared_network_mode', 'legacy_db_data_bind',
    'database_host_port', 'legacy_api_port', 'external_database', 'legacy_service_network',
])
def test_compose_overrides_cannot_import_legacy_resources(launcher, rendered_config, case):
    changed = deepcopy(rendered_config)
    if case == 'foreign_project':
        changed['name'] = 'securesphere'
    elif case == 'external_volume':
        changed['volumes']['postgres-data']['external'] = True
    elif case == 'legacy_volume':
        changed['volumes']['postgres-data']['name'] = 'securesphere_postgres-data'
    elif case == 'external_network':
        changed['networks']['default']['external'] = True
    elif case == 'legacy_network':
        changed['networks']['default']['name'] = 'securesphere_default'
    elif case == 'fixed_api_name':
        changed['services']['api']['container_name'] = 'securesphere-api'
    elif case == 'shared_network_mode':
        changed['services']['api']['network_mode'] = 'container:securesphere-api'
    elif case == 'legacy_db_data_bind':
        changed['services']['db']['volumes'][0] = {'type': 'bind', 'source': '/legacy/postgres', 'target': '/var/lib/postgresql/data'}
    elif case == 'database_host_port':
        changed['services']['db']['ports'] = [{'published': '5432', 'target': 5432}]
    elif case == 'legacy_api_port':
        changed['services']['api']['ports'][0]['published'] = '8000'
    elif case == 'external_database':
        changed['services']['migrate']['environment']['SECURESPHERE_DATABASE_URL'] = 'postgresql+psycopg://postgres:test@securesphere-db-1:5432/securesphere'
    elif case == 'legacy_service_network':
        changed['services']['api']['networks'] = {'securesphere_default': None}
    with pytest.raises(ValueError):
        launcher.validate_compose_config(changed)


@pytest.mark.parametrize('kind,logical', [('volume', 'postgres-data'), ('network', 'default')])
def test_existing_same_named_but_foreign_resource_stops_before_compose_mutation(launcher, monkeypatch, rendered_config, kind, logical):
    calls = []

    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        calls.append(call)
        assert call[:2] in (['docker', 'volume'], ['docker', 'network'])
        assert call[2] in ('ls', 'inspect')
        if call[2] == 'ls':
            return OWN_PROJECT + '_' + logical if call[1] == kind else ''
        return json.dumps([{'Labels': {'com.docker.compose.project': 'securesphere',
                                      'com.docker.compose.' + kind: logical}}])

    monkeypatch.setattr(launcher, 'command', execute)
    with pytest.raises(RuntimeError):
        launcher.preflight_resources(rendered_config)
    assert any(call[2] == 'inspect' for call in calls)


def test_legacy_private_state_is_rejected_without_touching_its_files(launcher, tmp_path):
    checkout = tmp_path / 'checkout'
    checkout.mkdir()
    legacy = tmp_path / '.securesphere-local'
    legacy.mkdir()
    identity = legacy / 'settings.json'
    saved = b'{"project":"securesphere","private_identity":"preserve"}'
    identity.write_bytes(saved)
    launcher.PROJECT = checkout
    with pytest.raises(ValueError):
        launcher.validate_state(legacy, allow_new=True)
    assert identity.read_bytes() == saved


def cluster_identity(module):
    return {'name': module.CLUSTER, 'node': module.NODE, 'registry': module.REGISTRY,
            'project': OWN_PROJECT, 'port': 15010, 'namespace': module.NAMESPACE}


@pytest.mark.parametrize('action', ['cluster', 'deploy', 'exercise_runtime', 'stop_cluster'])
def test_legacy_cluster_marker_is_rejected_before_any_side_effect(cluster_module, monkeypatch, state, action):
    saved = {'name': 'securesphere-local', 'node': 'securesphere-local-control-plane',
             'registry': 'securesphere-local-registry', 'project': 'securesphere', 'port': 5010,
             'namespace': cluster_module.NAMESPACE}
    marker = state / 'cluster.json'
    original = json.dumps(saved).encode()
    marker.write_bytes(original)
    monkeypatch.setattr(cluster_module, 'command', lambda *a, **k: pytest.fail('Legacy state must fail before Docker'))
    monkeypatch.setattr(cluster_module, 'api_env', lambda *a, **k: pytest.fail('Legacy state must fail before discovery'))
    with pytest.raises(ValueError):
        getattr(cluster_module, action)(state)
    assert marker.read_bytes() == original


def test_stop_prevalidates_both_cluster_resources_before_stopping_either(cluster_module, monkeypatch, state):
    (state / 'cluster.json').write_text(json.dumps(cluster_identity(cluster_module)), encoding='utf-8')
    selected = []

    def owned(name):
        selected.append(name)
        if name == cluster_module.REGISTRY:
            raise RuntimeError('Registry belongs to another installation')
        return {'Id': 'a' * 64}

    monkeypatch.setattr(cluster_module, 'owned_container', owned)
    monkeypatch.setattr(cluster_module, 'command', lambda *a, **k: pytest.fail('No stop before all ownership checks pass'))
    with pytest.raises(RuntimeError, match='another installation'):
        cluster_module.stop_cluster(state)
    assert selected == [cluster_module.NODE, cluster_module.REGISTRY]


def test_stop_uses_only_verified_cluster_container_ids(cluster_module, monkeypatch, state):
    (state / 'cluster.json').write_text(json.dumps(cluster_identity(cluster_module)), encoding='utf-8')
    identifiers = {cluster_module.NODE: 'a' * 64, cluster_module.REGISTRY: 'b' * 64}
    monkeypatch.setattr(cluster_module, 'owned_container', lambda name: {'Id': identifiers[name]})
    calls = []
    monkeypatch.setattr(cluster_module, 'command', lambda arguments, **k: calls.append(list(arguments)) or '')
    cluster_module.stop_cluster(state)
    assert calls == [['docker', 'stop', 'a' * 64], ['docker', 'stop', 'b' * 64]]


@pytest.mark.parametrize('kind', ['node', 'registry'])
def test_kind_and_registry_same_named_foreign_container_is_never_adopted(cluster_module, monkeypatch, kind):
    name = cluster_module.NODE if kind == 'node' else cluster_module.REGISTRY
    resource = {'Id': 'a' * 64, 'Name': '/' + name,
                'Config': {'Labels': {'io.x-k8s.kind.cluster': 'securesphere-local',
                                      'securesphere.local': 'securesphere-local'}},
                'NetworkSettings': {'Ports': {'5000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '15010'}]}}}
    monkeypatch.setattr(cluster_module, 'inspect', lambda selected: resource)
    with pytest.raises(RuntimeError):
        cluster_module.owned_container(name)


@pytest.mark.parametrize('binding', [
    {'HostIp': '127.0.0.1', 'HostPort': '5010'},
    {'HostIp': '0.0.0.0', 'HostPort': '15010'},
])
def test_registry_must_use_its_dedicated_loopback_binding(cluster_module, monkeypatch, binding):
    resource = {'Id': 'a' * 64, 'Name': '/' + cluster_module.REGISTRY,
                'Config': {'Labels': {'securesphere.local': cluster_module.CLUSTER}},
                'NetworkSettings': {'Ports': {'5000/tcp': [binding]}}}
    monkeypatch.setattr(cluster_module, 'inspect', lambda selected: resource)
    with pytest.raises(RuntimeError):
        cluster_module.owned_container(cluster_module.REGISTRY)


def test_kubectl_executes_only_verified_integration_node_id(cluster_module, monkeypatch):
    monkeypatch.setattr(cluster_module, 'owned_container', lambda name: {'Id': 'a' * 64})
    calls = []
    monkeypatch.setattr(cluster_module, 'command', lambda arguments, **k: calls.append(list(arguments)) or 'ready')
    assert cluster_module.kubectl('get', '--raw=/readyz') == 'ready'
    assert calls[0][:4] == ['docker', 'exec', '-i', 'a' * 64]
    assert 'securesphere-local-control-plane' not in calls[0]


def test_foreign_registry_push_is_rejected_before_tagging_or_pushing_images(cluster_module, monkeypatch):
    monkeypatch.setattr(cluster_module, 'owned_container', lambda name: {'Id': 'a' * 64})
    monkeypatch.setattr(cluster_module, 'command', lambda *a, **k: pytest.fail('No tagging or push to foreign registry'))
    with pytest.raises(ValueError):
        cluster_module.push('sha256:' + 'c' * 64, 'localhost:5010/securesphere/application:release')


@pytest.mark.parametrize('action', ['up', 'up_assessment'])
def test_failed_fresh_bootstrap_claims_own_state_and_resumes_without_replacing_identity(launcher, monkeypatch, tmp_path, action):
    checkout = tmp_path / 'checkout'
    checkout.mkdir()
    (checkout / '.git').mkdir()
    private = tmp_path / 'fresh-integration'
    monkeypatch.setattr(launcher, 'PROJECT', checkout)
    if action == 'up':
        launcher.initialize()
    attempts = []

    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        if call[0] == 'whoami':
            return 'test-operator'
        if call[0] == 'icacls':
            return ''
        if call[:2] == ['docker', 'ps']:
            return ''
        assert call[:2] == ['docker', 'compose']
        assert call[call.index('--project-name') + 1] == OWN_PROJECT
        claimed = launcher.read_settings(private)
        assert claimed['profile'] == ('assessment' if action == 'up_assessment' else 'delivery')
        attempts.append(call)
        raise RuntimeError('Simulated bootstrap interruption')

    monkeypatch.setattr(launcher, 'command', execute)
    with pytest.raises(RuntimeError, match='bootstrap interruption'):
        getattr(launcher, action)(private)
    assert (checkout / '.env').is_file()
    environment = (checkout / '.env').read_bytes()
    identity = (private / 'settings.json').read_bytes()
    (private / 'unfinished-step.txt').write_text('Preserve interrupted setup state', encoding='utf-8')
    with pytest.raises(RuntimeError, match='bootstrap interruption'):
        getattr(launcher, action)(private)
    assert len(attempts) == 2
    assert (private / 'settings.json').read_bytes() == identity
    assert (checkout / '.env').read_bytes() == environment
    assert (private / 'unfinished-step.txt').read_text(encoding='utf-8') == 'Preserve interrupted setup state'


@pytest.mark.parametrize('action', ['up', 'up_assessment'])
@pytest.mark.parametrize('foreign', [False, True], ids=['unowned-nonempty', 'foreign-settings'])
def test_startup_never_claims_or_rewrites_unowned_private_state(launcher, monkeypatch, tmp_path, action, foreign):
    checkout = tmp_path / 'checkout'
    checkout.mkdir()
    private = tmp_path / 'operator-private'
    private.mkdir()
    preserved = private / ('settings.json' if foreign else 'operator-secret.txt')
    original = b'{"project":"securesphere","api_port":8000,"monitoring":true}' if foreign else b'Existing private state'
    preserved.write_bytes(original)
    monkeypatch.setattr(launcher, 'PROJECT', checkout)
    monkeypatch.setattr(launcher, 'command', lambda *a, **k: pytest.fail('Unowned state must fail before commands or ACL changes'))
    monkeypatch.setattr(launcher, 'initialize', lambda *a, **k: pytest.fail('Unowned state must fail before initialization'))
    monkeypatch.setattr(launcher, 'claim_state', lambda *a, **k: pytest.fail('Unowned state must never be claimed'))
    with pytest.raises(ValueError):
        getattr(launcher, action)(private)
    assert preserved.read_bytes() == original
    assert sorted(path.name for path in private.iterdir()) == [preserved.name]


def test_full_monitoring_overlay_is_resolved_and_owned_before_compose_up(launcher, monkeypatch, state, rendered_config):
    full = deepcopy(rendered_config)
    full['services']['runner'] = {'networks': {'default': None}, 'environment': {
        'SECURESPHERE_DATABASE_URL': 'postgresql+psycopg://securesphere_app:test@db:5432/securesphere'}}
    for service, host_port, target in [('prometheus', 19090, 9090), ('grafana', 13000, 3000)]:
        full['services'][service] = {'networks': {'default': None},
            'ports': [{'host_ip': '127.0.0.1', 'published': str(host_port), 'target': target, 'protocol': 'tcp'}],
            'volumes': [{'type': 'volume', 'source': service + '-data', 'target': '/data'}]}
        full['volumes'][service + '-data'] = {'name': OWN_PROJECT + '_' + service + '-data'}
    calls = []

    def execute(arguments, **kwargs):
        call = list(map(str, arguments))
        calls.append(call)
        if call[:2] == ['docker', 'compose']:
            assert call[call.index('--project-name') + 1] == OWN_PROJECT
            assert str(ROOT / 'compose.yaml') in call
            assert str(ROOT / 'compose.monitoring.yaml') in call
            assert str(state / 'compose.local.json') in call
            assert call[call.index('--profile') + 1] == 'monitoring'
            if call[-3:] == ['config', '--format', 'json']:
                return json.dumps(full)
            assert any(previous[:3] == ['docker', 'volume', 'ls'] for previous in calls[:-1])
            assert any(previous[:3] == ['docker', 'network', 'ls'] for previous in calls[:-1])
            assert call[-7:] == ['up', '-d', '--no-build', 'runner', 'api', 'prometheus', 'grafana']
            return 'integration-only'
        assert call[:3] in (['docker', 'volume', 'ls'], ['docker', 'network', 'ls'])
        return ''

    monkeypatch.setattr(launcher, 'command', execute)
    assert launcher.compose(state, 'up', '-d', '--no-build', 'runner', 'api', 'prometheus', 'grafana') == 'integration-only'
    assert calls[0][-3:] == ['config', '--format', 'json']

"""Provision and operate the complete LOCAL profile. Requires Docker and Python 3.12.

Private state stays outside the checkout. Existing database data and other clusters
are preserved. The trusted runner alone receives the Docker socket/signing key.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import io
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

PROJECT = Path(__file__).resolve().parents[1]
VERSION = '1.0.0'
COMPOSE_PROJECT = 'securesphere-integration'
API_HOST_PORT = 18000
API_BASE_URL = f'http://127.0.0.1:{API_HOST_PORT}'
DEFAULT_STATE = PROJECT.parent / '.securesphere-integration'


class IntegrationServiceNotFound(RuntimeError):
    """The dedicated integration service does not exist; never adopt a fallback."""


def command(args, *, input=None, timeout=1800, cwd=PROJECT):
    result = subprocess.run([str(a) for a in args], input=input, capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=timeout, cwd=cwd)
    if result.returncode:
        raise RuntimeError(f'{args[0]} {args[1]} failed (exit {result.returncode}); inspect service/build logs.')
    return result.stdout.strip()


def private_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')
    path.chmod(0o600)


def write_json(path, value):
    private_write(path, json.dumps(value, indent=2) + '\n')


def daemon_path(path):
    path = Path(path).resolve()
    if os.name == 'nt':
        drive, tail = path.drive, path.as_posix()[2:]
        if not re.fullmatch(r'[A-Za-z]:', drive):
            raise ValueError('Use a local Windows drive, not a UNC path.')
        return '/run/desktop/mnt/host/' + drive[0].lower() + tail
    return str(path)


def inspect(name):
    return json.loads(command(['docker', 'inspect', name]))[0]


def image_id(name):
    return json.loads(command(['docker', 'image', 'inspect', name]))[0]['Id']


def read_settings(state):
    config = json.loads((Path(state) / 'settings.json').read_text(encoding='utf-8'))
    if (not isinstance(config, dict) or config.get('project') != COMPOSE_PROJECT
            or config.get('api_port') != API_HOST_PORT or not isinstance(config.get('monitoring'), bool)):
        raise ValueError('State does not belong to this isolated integration. Use a fresh dedicated state directory; legacy settings are never adopted.')
    return config


def validate_state(state, *, allow_new=False):
    state = Path(state).resolve()
    if state.is_relative_to(PROJECT) or state == PROJECT.parent or state == PROJECT.parent / '.securesphere-local':
        raise ValueError('Use a dedicated integration state directory outside the checkout, never the legacy .securesphere-local directory.')
    if (state / 'settings.json').exists():
        read_settings(state)
    elif not allow_new or (state.exists() and any(state.iterdir())):
        raise ValueError('Integration state is missing or unowned. Use a fresh empty directory; existing private state is never migrated automatically.')
    return state


def claim_state(state, profile):
    """Mark fresh private state before provisioning, so interrupted setup can resume."""
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == 'nt':
        owner = command(['whoami'])
        command(['icacls', state, '/inheritance:r', '/grant:r', owner + ':(OI)(CI)F', 'SYSTEM:(OI)(CI)F'])
    if not (state / 'settings.json').exists():
        write_json(state / 'settings.json', {'project': COMPOSE_PROJECT, 'api_port': API_HOST_PORT,
            'version': VERSION, 'profile': profile, 'monitoring': True, 'source': str(PROJECT),
            'created_at': datetime.now(timezone.utc).isoformat()})


def service_container(service):
    if service not in {'api', 'db', 'runner', 'migrate', 'prometheus', 'grafana'}:
        raise ValueError('Unknown integration service.')
    output = command(['docker', 'ps', '--all', '--no-trunc',
        '--filter', 'label=com.docker.compose.project=' + COMPOSE_PROJECT,
        '--filter', 'label=com.docker.compose.service=' + service,
        '--filter', 'label=com.docker.compose.oneoff=False', '--format', '{{.ID}}'])
    identifiers = output.splitlines()
    if not identifiers:
        raise IntegrationServiceNotFound(f'The integration {service} service does not exist. Start this integration first.')
    if len(identifiers) != 1 or not re.fullmatch(r'[0-9a-f]{64}', identifiers[0]):
        raise RuntimeError('Integration service discovery is ambiguous or invalid; no container was selected.')
    container = inspect(identifiers[0])
    labels = container.get('Config', {}).get('Labels') or {}
    if (container.get('Id') != identifiers[0] or labels.get('com.docker.compose.project') != COMPOSE_PROJECT
            or labels.get('com.docker.compose.service') != service
            or labels.get('com.docker.compose.oneoff', 'False').lower() != 'false'):
        raise RuntimeError('Container ownership does not match the integration project and service.')
    return container


def shared_network(*containers):
    common = set.intersection(*(set(c['NetworkSettings']['Networks']) for c in containers))
    owned = []
    for name in sorted(common):
        network = json.loads(command(['docker', 'network', 'inspect', name]))[0]
        labels = network.get('Labels') or {}
        if (labels.get('com.docker.compose.project') == COMPOSE_PROJECT
                and labels.get('com.docker.compose.network') == 'default'
                and network.get('Name') == COMPOSE_PROJECT + '_default'):
            if all(c['NetworkSettings']['Networks'][name].get('NetworkID') == network.get('Id') for c in containers):
                owned.append(name)
    if len(owned) != 1:
        raise RuntimeError('Services do not share exactly one owned integration network.')
    return owned[0]


def api_env(state=None):
    if state is not None:
        read_settings(state)
    container = service_container('api')
    return container, dict(item.split('=', 1) for item in container['Config']['Env'] if '=' in item)


def api_address(container):
    bindings = container.get('NetworkSettings', {}).get('Ports', {}).get('8000/tcp')
    if (not container.get('State', {}).get('Running')
            or bindings != [{'HostIp': '127.0.0.1', 'HostPort': str(API_HOST_PORT)}]):
        raise RuntimeError('The integration API is not running on its dedicated loopback port.')
    return API_BASE_URL


def validate_compose_config(config):
    """Reject overrides that could import a legacy service, network or data volume."""
    if config.get('name') != COMPOSE_PROJECT:
        raise ValueError('Compose project must be the dedicated integration project.')
    services = config.get('services', {})
    if not {'api', 'db', 'migrate'} <= services.keys() or not services.keys() <= {'api', 'db', 'migrate', 'runner', 'prometheus', 'grafana'}:
        raise ValueError('Unexpected integration services.')
    for kind in ('volumes', 'networks'):
        for name, resource in config.get(kind, {}).items():
            if resource.get('external') or resource.get('name') != COMPOSE_PROJECT + '_' + name:
                raise ValueError('Integration resources must be project-owned; external or legacy resources are forbidden.')
    for name, service in services.items():
        if service.get('container_name') or service.get('network_mode') or service.get('volumes_from') or service.get('external_links'):
            raise ValueError('Global container identities and shared external service configuration are forbidden.')
        if set(service.get('networks', {})) != {'default'}:
            raise ValueError('Integration services must use only their own default network.')
        for mount in service.get('volumes', []):
            if mount['type'] == 'volume' and mount['source'] not in config.get('volumes', {}):
                raise ValueError('Unknown integration volume.')
        database = service.get('environment', {}).get('SECURESPHERE_DATABASE_URL')
        if database:
            parsed = urlsplit(database)
            if (parsed.scheme != 'postgresql+psycopg' or parsed.hostname != 'db' or parsed.port != 5432
                    or parsed.path != '/securesphere' or parsed.query or parsed.fragment):
                raise ValueError('Integration database clients must address their own db service.')
    data_mounts = [m for m in services['db'].get('volumes', []) if m.get('target') == '/var/lib/postgresql/data']
    if len(data_mounts) != 1 or data_mounts[0].get('type') != 'volume' or data_mounts[0].get('source') != 'postgres-data':
        raise ValueError('The database must use the integration-owned postgres-data volume.')
    ports = {'api': (API_HOST_PORT, 8000), 'prometheus': (19090, 9090), 'grafana': (13000, 3000)}
    for name, (published, target) in ports.items():
        if name not in services:
            continue
        bindings = services[name].get('ports', [])
        if len(bindings) != 1 or any(str(b.get('published')) != str(published) or b.get('target') != target
                or b.get('host_ip') != '127.0.0.1' or b.get('protocol', 'tcp') != 'tcp' for b in bindings):
            raise ValueError('Integration services require dedicated loopback host ports.')
    if services['db'].get('ports') or services.get('runner', {}).get('ports'):
        raise ValueError('The integration database and runner must not publish host ports.')
    return config


def preflight_resources(config):
    """Do not let Compose reuse a same-named volume/network owned by anyone else."""
    for kind, listing in (('volume', 'volumes'), ('network', 'networks')):
        names = set(command(['docker', kind, 'ls', '--format', '{{.Name}}']).splitlines())
        for logical, resource in config.get(listing, {}).items():
            name = resource['name']
            if name in names:
                metadata = json.loads(command(['docker', kind, 'inspect', name]))[0]
                labels = metadata.get('Labels') or {}
                if (labels.get('com.docker.compose.project') != COMPOSE_PROJECT
                        or labels.get('com.docker.compose.' + kind) != logical):
                    raise RuntimeError('An existing volume or network is not owned by the integration; no changes were made.')


def base_compose(*args):
    return command(['docker', 'compose', '--project-name', COMPOSE_PROJECT, '--project-directory', PROJECT,
                    '--env-file', PROJECT / '.env', '-f', PROJECT / 'compose.yaml', *args])


def base_config():
    config = validate_compose_config(json.loads(base_compose('config', '--format', 'json')))
    preflight_resources(config)
    return config


def compose(state, *args):
    config = read_settings(state)
    call=['docker', 'compose', '--project-name', COMPOSE_PROJECT, '--project-directory', PROJECT, '--env-file', PROJECT / '.env']
    if config.get('monitoring'):
        call+=['--env-file',state/'monitoring.env']
    call+=['-f',PROJECT/'compose.yaml']
    if config.get('monitoring'):
        call+=['-f',PROJECT/'compose.monitoring.yaml','--profile','monitoring']
    call += ['-f', state / 'compose.local.json']
    desired = validate_compose_config(json.loads(command([*call, 'config', '--format', 'json'])))
    preflight_resources(desired)
    return command([*call, *args])


def openssl_path():
    executable = shutil.which('openssl')
    if not executable and os.name == 'nt':
        candidate = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/usr/bin/openssl.exe'
        if candidate.is_file(): executable = str(candidate)
    if not executable: raise RuntimeError('OpenSSL is required (included with Git for Windows).')
    return executable


def prepare_runner_tls(state):
    """Reconcile only known runner identities; renew before their last seven days."""
    executable = openssl_path()
    ca = state / 'pki'
    targets = {'server': state / 'runner-tls', 'client': state / 'api-tls'}
    for directory in (ca, *targets.values()):
        if directory.is_symlink():
            raise ValueError('Runner TLS directories must not be symbolic links.')
        directory.mkdir(parents=True, exist_ok=True)
    known = [ca / name for name in ('ca.key', 'ca.crt', 'ca.srl', 'server.key', 'server.crt',
                                    'server.csr', 'server.ext', 'client.key', 'client.crt', 'client.csr', 'client.ext')]
    for name, directory in targets.items():
        known.extend(directory / filename for filename in (name + '.key', name + '.crt', 'ca.crt', 'runner.token'))
    if any(path.is_symlink() or (path.exists() and not path.is_file()) for path in known):
        raise ValueError('Runner TLS files must be regular private files, not links or directories.')
    def openssl(*args): command([executable, *args], cwd=ca, timeout=30)
    renew = False
    try:
        for name in ('ca', 'server', 'client'):
            certificate, key = ca / (name + '.crt'), ca / (name + '.key')
            if not certificate.is_file() or not key.is_file():
                raise RuntimeError('A runner identity is missing.')
            openssl('x509', '-checkend', str(7 * 24 * 60 * 60), '-noout', '-in', certificate)
            public_certificate = command([executable, 'x509', '-in', certificate, '-pubkey', '-noout'], cwd=ca, timeout=30)
            public_key = command([executable, 'pkey', '-in', key, '-pubout'], cwd=ca, timeout=30)
            if public_certificate != public_key:
                raise RuntimeError('Runner certificate and key do not match.')
        openssl('verify', '-CAfile', 'ca.crt', '-purpose', 'sslserver', '-verify_hostname', 'runner', 'server.crt')
        openssl('verify', '-CAfile', 'ca.crt', '-purpose', 'sslclient', 'client.crt')
        for name, directory in targets.items():
            for filename in (name + '.key', name + '.crt', 'ca.crt'):
                if not (directory / filename).is_file() or (directory / filename).read_bytes() != (ca / filename).read_bytes():
                    raise RuntimeError('A mounted runner identity is missing or inconsistent.')
    except (RuntimeError, OSError, UnicodeError):
        renew = True
    if renew:
        openssl('req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt',
                '-days', '30', '-subj', '/CN=SecureSphere local runner CA', '-addext', 'basicConstraints=critical,CA:TRUE')
        for name, subject, extension in [('server', 'runner', 'subjectAltName=DNS:runner\nextendedKeyUsage=serverAuth'),
                                         ('client', 'securesphere-api', 'extendedKeyUsage=clientAuth')]:
            target = targets[name]
            openssl('req', '-newkey', 'rsa:3072', '-nodes', '-keyout', name + '.key', '-out', name + '.csr',
                    '-subj', '/CN=' + subject)
            private_write(ca / (name + '.ext'), extension + '\nbasicConstraints=CA:FALSE\n')
            openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
                    '-out', name + '.crt', '-days', '30', '-extfile', name + '.ext')
            for suffix in ('key', 'crt'):
                shutil.copyfile(ca / (name + '.' + suffix), target / (name + '.' + suffix))
            shutil.copyfile(ca / 'ca.crt', target / 'ca.crt')
    token = None
    for directory in (targets['client'], targets['server']):
        try:
            with (directory / 'runner.token').open('r', encoding='ascii') as source:
                candidate = source.read(258).strip()
            if re.fullmatch(r'[A-Za-z0-9_-]{32,256}', candidate):
                token = candidate
                break
        except (OSError, UnicodeError):
            pass
    token = token or secrets.token_urlsafe(48)
    for directory in targets.values():
        private_write(directory / 'runner.token', token)
    for path in known:
        if path.suffix == '.key' and path.is_file():
            path.chmod(0o600)


def initialize(create_source_baseline=False):
    """One-time archive setup; preserve existing environment and repository history."""
    environment=PROJECT/'.env'
    if not environment.exists():
        values={'SECURESPHERE_SOURCE_PATH':PROJECT.as_posix(),
            'SECURESPHERE_LOCKFILE_RELATIVE':'backend/requirements.txt',
            'SECURESPHERE_API_KEY':secrets.token_hex(32),
            'SECURESPHERE_REPORTING_TOKEN':secrets.token_hex(32),
            'SECURESPHERE_DB_ADMIN_PASSWORD':secrets.token_hex(32),
            'SECURESPHERE_DB_APP_PASSWORD':secrets.token_hex(32),
            'SECURESPHERE_REQUIRE_SIGNED_COMMITS':'false','SECURESPHERE_POLICY_ENABLED':'true'}
        private_write(environment,'\n'.join(k+'='+v for k,v in values.items())+'\n')
        print('Private .env created with generated credentials; values withheld.')
    if create_source_baseline and not (PROJECT/'.git').exists():
        # Check identity before creating history, and never invent an author.
        command(['git','var','GIT_AUTHOR_IDENT'])
        command(['git','init','--initial-branch=main'])
        command(['git','config','--local','core.autocrlf','false'])
        if command(['git','check-ignore','.env'])!='.env':raise RuntimeError('.env must be ignored before creating a source baseline.')
        command(['git','add','--all'])
        command(['git','commit','-m','Initialize SecureSphere local source baseline'])
        print('Local source baseline created using the configured Git identity; nothing pushed.')
    print('Initialization complete. Existing .env/history were preserved. Run up --assessment-only to assess GitHub repositories.')


def up_assessment(state):
    """Provision the repository product without builders, signing keys or Kubernetes."""
    state = validate_state(state, allow_new=True)
    initialize()
    ensure_idle(state)
    claim_state(state, 'assessment')
    print('Building the repository assessment services...',flush=True)
    desired=base_config()
    base_compose('build')
    base_compose('up','-d','db','migrate')
    state.mkdir(parents=True,exist_ok=True,mode=0o700)
    if os.name=='nt':
        owner=command(['whoami'])
        command(['icacls',state,'/inheritance:r','/grant:r',owner+':(OI)(CI)F','SYSTEM:(OI)(CI)F'])
    prepare_runner_tls(state)
    command(['docker','build','--tag','securesphere-integration-controller:'+VERSION,'-f','build/controller.Dockerfile','.'])
    for filename in ('metrics-token.txt','grafana-password.txt'):
        if not (state/filename).exists():private_write(state/filename,secrets.token_hex(32)+'\n')
    private_write(state/'monitoring.env','SECURESPHERE_METRICS_TOKEN_FILE='+(state/'metrics-token.txt').as_posix()+'\n'
        +'SECURESPHERE_GRAFANA_PASSWORD_FILE='+(state/'grafana-password.txt').as_posix()+'\n')
    values=desired['services']['api']['environment']
    env={'PYTHONPATH':'/app','SECURESPHERE_DATABASE_URL':values['SECURESPHERE_DATABASE_URL'],
        'SECURESPHERE_ASSESSMENTS_ENABLED':'true','SECURESPHERE_ASSESSMENT_IMAGE':image_id('securesphere-integration-api:'+VERSION),
        'SECURESPHERE_RUNNER_TOKEN_FILE':'/runner-tls/runner.token','SECURESPHERE_DELIVERY_PROFILE':'assessment'}
    def mount(host,target,readonly=True):return {'type':'bind','source':str(host),'target':target,'read_only':readonly}
    runner={'image':image_id('securesphere-integration-controller:'+VERSION),'user':'10001:0','env_file':[str(state/'runner.env')],
        'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],'mem_limit':'2g','cpus':2,
        'pids_limit':256,'tmpfs':['/tmp:rw,noexec,nosuid,size=256m,mode=1777'],'restart':'unless-stopped',
        'volumes':[mount('/var/run/docker.sock','/var/run/docker.sock',False),mount(state/'runner-tls','/runner-tls')]}
    token_file=os.environ.get('SECURESPHERE_GITHUB_TOKEN_FILE','')
    if token_file:
        path=Path(token_file).resolve()
        if not path.is_file() or path.is_relative_to(PROJECT):raise ValueError('Use a private GitHub token file outside the checkout.')
        env['SECURESPHERE_GITHUB_TOKEN_FILE']='/github-auth/token'
        runner['volumes'].append(mount(path,'/github-auth/token'))
    private_write(state/'runner.env','\n'.join(k+'='+v for k,v in env.items())+'\n')
    api={'environment':{'SECURESPHERE_RUNNER_URL':'https://runner:8445','SECURESPHERE_DELIVERY_PROFILE':'assessment',
        'SECURESPHERE_RUNNER_TOKEN_FILE':'/runner-client/runner.token','SECURESPHERE_RUNNER_CA_FILE':'/runner-client/ca.crt',
        'SECURESPHERE_RUNNER_CERT_FILE':'/runner-client/client.crt','SECURESPHERE_RUNNER_KEY_FILE':'/runner-client/client.key',
        'SECURESPHERE_DEPLOYMENT_ENABLED':'false'},'depends_on':['runner'],
        'volumes':[mount(state/'api-tls','/runner-client')]}
    write_json(state/'compose.local.json',{'services':{'api':api,'runner':runner}})
    write_json(state/'settings.json',{'project':COMPOSE_PROJECT,'api_port':API_HOST_PORT,'version':VERSION,'profile':'assessment','monitoring':True,
        'source':str(PROJECT),'created_at':datetime.now(timezone.utc).isoformat()})
    compose(state,'up','-d','--no-build','runner','api','prometheus','grafana')
    for _ in range(60):
        try:
            capability=api_request('/api/v1/assessments/capabilities',state=state)
            if capability['available'] and check_runner(state).get('assessment_worker')=='ready':
                print('Repository workspace ready: '+API_BASE_URL+'/scan/',flush=True)
                return
        except (RuntimeError,OSError,ValueError):pass
        time.sleep(1)
    raise RuntimeError('The assessment worker did not become ready. Run doctor and inspect its logs.')


def doctor(state):
    result={'profile':read_settings(state).get('profile','delivery'),
        'docker':bool(command(['docker','info','--format','{{.ServerVersion}}']))}
    result['api']=api_request('/health',state=state)
    result['worker']=check_runner(state)
    result['assessments']=api_request('/api/v1/assessments/capabilities',state=state)
    result['workspace']=API_BASE_URL+'/scan/'
    print(json.dumps(result,indent=2))
    if not result['assessments']['available'] or result['worker'].get('assessment_worker')!='ready':
        raise RuntimeError('Assessment worker is unavailable. Resume with up --assessment-only.')


def prepare_runtime_inventory(state, runtime_image):
    """Export inert runtime distribution metadata and configure the default SBOM check.

    This compares the runtime's recorded Python distributions with the lockfile;
    it does not perform dependency resolution or prove exhaustive image parity.
    """
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', runtime_image):
        raise RuntimeError('Runtime inventory requires an immutable image identity.')
    inventory=state/'inventory'
    inventory.mkdir(exist_ok=True)
    extractor="""import sys,tarfile,sysconfig
from pathlib import Path
root=Path(sysconfig.get_paths()['purelib'])
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|') as archive:
 for path in sorted(root.glob('*.dist-info/METADATA')):
  archive.add(path,arcname=path.relative_to(root).as_posix(),recursive=False)
"""
    result=subprocess.run(['docker','run','--rm','--network','none','--read-only','--entrypoint','python',
        runtime_image,'-I','-c',extractor],capture_output=True,timeout=30)
    if result.returncode or len(result.stdout)>8*1024*1024:raise RuntimeError('Runtime inventory extraction failed.')
    with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
        members=archive.getmembers()
        wanted=set()
        for member in members:
            parts=Path(member.name).parts
            if (not member.isfile() or len(parts)!=2 or not parts[0].endswith('.dist-info') or parts[1]!='METADATA'
                    or member.size>1024*1024 or '/' in parts[0] or '\\' in parts[0] or parts[0] in wanted):
                raise RuntimeError('Runtime inventory contains an invalid entry.')
            wanted.add(parts[0])
        if not wanted:raise RuntimeError('Runtime inventory is empty.')
        archive.extractall(inventory,filter='data')
    for existing in inventory.iterdir():
        if existing.name not in wanted:
            if not existing.is_dir() or existing.is_symlink():raise RuntimeError('Unexpected runtime inventory entry.')
            for leaf in existing.iterdir():
                if leaf.name!='METADATA' or not leaf.is_file():raise RuntimeError('Unexpected inventory file.')
                leaf.unlink()
            existing.rmdir()
    return {'SECURESPHERE_SBOM_SITE_PACKAGES':daemon_path(inventory)}


def up(state):
    state = validate_state(state, allow_new=True)
    if not (PROJECT / '.env').is_file():
        raise RuntimeError('Create the private .env described in README before starting the local profile.')
    ensure_idle(state)
    claim_state(state, 'delivery')
    initialize(create_source_baseline=True)
    print('Building the API and provisioning trusted local tools...', flush=True)
    desired=base_config()
    base_compose('build')
    base_compose('up','-d','db','migrate')
    values=desired['services']['api']['environment']
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == 'nt':
        # Windows chmod is not an ACL. Restrict generated credentials to the current owner/System.
        owner = command(['whoami'])
        command(['icacls', state, '/inheritance:r', '/grant:r', owner + ':(OI)(CI)F', 'SYSTEM:(OI)(CI)F'])
    prepare_runner_tls(state)
    for folder in ('signing', 'artifacts', 'images', 'cache'):
        (state / folder).mkdir(exist_ok=True)
    for filename in ('metrics-token.txt','grafana-password.txt'):
        if not (state/filename).exists():private_write(state/filename,secrets.token_hex(32)+'\n')
    private_write(state/'monitoring.env','SECURESPHERE_METRICS_TOKEN_FILE='+(state/'metrics-token.txt').as_posix()+'\n'
        +'SECURESPHERE_GRAFANA_PASSWORD_FILE='+(state/'grafana-password.txt').as_posix()+'\n')
    for tag, dockerfile in [('securesphere-integration-controller', 'build/controller.Dockerfile'),
                            ('securesphere-integration-builder', 'build/Dockerfile'), ('securesphere-integration-runtime', 'runtime/Dockerfile')]:
        command(['docker', 'build', '--tag', tag + ':' + VERSION, '-f', dockerfile, '.'])
    runtime_image = image_id('securesphere-integration-runtime:'+VERSION)
    inventory_env = prepare_runtime_inventory(state, runtime_image)
    api_image = image_id('securesphere-integration-api:' + VERSION)
    signing_env = state / 'signing.env'
    if not signing_env.exists(): private_write(signing_env, 'COSIGN_PASSWORD=' + secrets.token_hex(32) + '\n')
    if not (state / 'signing/cosign.key').exists():
        command(['docker', 'run', '--rm', '--network', 'none', '--env-file', signing_env,
                 '--mount', f'type=bind,source={state / "signing"},target=/keys', '--workdir', '/keys',
                 '--entrypoint', 'cosign', api_image, 'generate-key-pair'])
    print('Refreshing the independent vulnerability database...', flush=True)
    command(['docker', 'run', '--rm', '--mount', f'type=bind,source={state / "cache"},target=/cache',
             '--entrypoint', 'trivy', api_image, 'image', '--download-db-only', '--cache-dir', '/cache'])
    source = Path(next(m['source'] for m in desired['services']['api']['volumes'] if m['target'] == '/source')).resolve()
    # Validate this exact shared path exists in the daemon, not just inside the runner.
    check = command(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'python',
        '--mount', f'type=bind,source={daemon_path(source)},target=/probe,readonly', api_image,
        '-c', "from pathlib import Path; assert Path('/probe/.git').is_dir(); print('ok')"])
    if check != 'ok': raise RuntimeError('Docker daemon cannot access the configured Git checkout.')
    prefix = daemon_path(state)
    env = {'PYTHONPATH': '/app', 'DOCKER_CONFIG': '/tmp/docker-config', 'BUILDX_CONFIG': '/tmp/buildx',
        'SECURESPHERE_ASSESSMENTS_ENABLED':'true','SECURESPHERE_ASSESSMENT_IMAGE':api_image,
        'SECURESPHERE_DATABASE_URL': values['SECURESPHERE_DATABASE_URL'],
        'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'safe.directory', 'GIT_CONFIG_VALUE_0': daemon_path(source),
        'SECURESPHERE_SOURCE_REPO': daemon_path(source),
        'SECURESPHERE_DEPENDENCY_LOCKFILE': daemon_path(source) + '/' + values['SECURESPHERE_DEPENDENCY_LOCKFILE'].removeprefix('/source/'),
        'SECURESPHERE_REQUIRE_SIGNED_COMMITS': values.get('SECURESPHERE_REQUIRE_SIGNED_COMMITS', 'false'),
        'SECURESPHERE_BUILD_ENABLED': 'true', 'SECURESPHERE_SIGNING_ENABLED': 'true',
        'SECURESPHERE_CONTAINER_ENABLED': 'true', 'SECURESPHERE_POLICY_ENABLED': 'true',
        'SECURESPHERE_IMAGE_SIGNING_ENABLED': 'true',
        'SECURESPHERE_BUILD_IMAGE': image_id('securesphere-integration-builder:' + VERSION),
        'SECURESPHERE_RUNTIME_BASE': runtime_image, 'SECURESPHERE_TRIVY_IMAGE': api_image,
        'SECURESPHERE_ARTIFACT_ROOT': prefix + '/artifacts', 'SECURESPHERE_IMAGE_OUTPUT_ROOT': prefix + '/images',
        'SECURESPHERE_TRIVY_CACHE': prefix + '/cache', 'SECURESPHERE_CONTAINER_MIN_SEVERITY': 'HIGH',
        'SECURESPHERE_SIGNING_KEY': prefix + '/signing/cosign.key', 'SECURESPHERE_SIGNING_PUBLIC_KEY': prefix + '/signing/cosign.pub',
        'SECURESPHERE_RUNNER_TOKEN_FILE': '/runner-tls/runner.token',
        'COSIGN_PASSWORD': signing_env.read_text(encoding='utf-8').strip().split('=', 1)[1]}
    env.update(inventory_env)
    private_write(state / 'runner.env', '\n'.join(k + '=' + v for k, v in env.items()) + '\n')
    def mount(host, target, readonly):
        return {'type': 'bind', 'source': str(host), 'target': target, 'read_only': readonly}
    runner = {'image': image_id('securesphere-integration-controller:' + VERSION), 'user': '10001:0',
        'env_file': [str(state / 'runner.env')], 'read_only': True, 'cap_drop': ['ALL'],
        'security_opt': ['no-new-privileges:true'], 'mem_limit': '2g', 'cpus': 2, 'pids_limit': 256,
        'tmpfs': ['/tmp:rw,noexec,nosuid,size=256m,mode=1777'], 'restart': 'unless-stopped',
        'volumes': [mount('/var/run/docker.sock', '/var/run/docker.sock', False),
                    mount(source, daemon_path(source), True), mount(state / 'runner-tls', '/runner-tls', True)]}
    for folder in ('artifacts', 'images', 'cache', 'signing','inventory'):
        runner['volumes'].append(mount(state / folder, prefix + '/' + folder, folder in ('cache', 'signing','inventory')))
    token_file=os.environ.get('SECURESPHERE_GITHUB_TOKEN_FILE','')
    if token_file:
        token_path=Path(token_file).resolve()
        if not token_path.is_file() or token_path.is_relative_to(PROJECT):raise ValueError('Use a private GitHub token file outside the checkout.')
        env['SECURESPHERE_GITHUB_TOKEN_FILE']='/github-auth/token'
        runner['volumes'].append(mount(token_path,'/github-auth/token',True))
        private_write(state/'runner.env','\n'.join(k+'='+v for k,v in env.items())+'\n')
    api = {'environment': {'SECURESPHERE_RUNNER_URL': 'https://runner:8445',
        'SECURESPHERE_RUNNER_TOKEN_FILE': '/runner-client/runner.token', 'SECURESPHERE_RUNNER_CA_FILE': '/runner-client/ca.crt',
        'SECURESPHERE_RUNNER_CERT_FILE': '/runner-client/client.crt', 'SECURESPHERE_RUNNER_KEY_FILE': '/runner-client/client.key',
        'SECURESPHERE_DEPLOYMENT_ENABLED': 'true', 'SECURESPHERE_DEPLOYMENT_NAMESPACES': 'securesphere-workloads',
        'SECURESPHERE_POLICY_ENABLED': 'true'}, 'depends_on': ['runner'],
        'volumes': [mount(state / 'api-tls', '/runner-client', True)]}
    write_json(state / 'compose.local.json', {'services': {'api': api, 'runner': runner}})
    write_json(state / 'settings.json', {'project': COMPOSE_PROJECT, 'api_port': API_HOST_PORT,
        'version': VERSION, 'source': str(source), 'monitoring':True, 'created_at': datetime.now(timezone.utc).isoformat()})
    compose(state, 'up', '-d', '--no-build', 'runner', 'api','prometheus','grafana')
    for _ in range(40):
        try:
            check_runner(state)
            print('Six-stage runner connected over mTLS. Dashboard: '+API_BASE_URL+'/dashboard/', flush=True)
            return
        except RuntimeError: time.sleep(1)
    raise RuntimeError('Runner did not become ready. Inspect runner logs; no verification was submitted.')


def check_runner(state=None):
    container, values = api_env(state)
    runner = service_container('runner')
    if not container.get('State', {}).get('Running') or not runner.get('State', {}).get('Running'):
        raise RuntimeError('The integration API and runner must both be running.')
    shared_network(container, runner)
    if values.get('SECURESPHERE_RUNNER_URL') != 'https://runner:8445':
        raise RuntimeError('The integration runner must use its private service identity.')
    script="""from app.services.runner_client import configured_runner
import os,ssl,http.client,json
assert configured_runner()
c=ssl.create_default_context(cafile=os.environ['SECURESPHERE_RUNNER_CA_FILE'])
c.load_cert_chain(os.environ['SECURESPHERE_RUNNER_CERT_FILE'],os.environ['SECURESPHERE_RUNNER_KEY_FILE'])
h=http.client.HTTPSConnection('runner',8445,context=c,timeout=10)
h.request('GET','/health')
r=h.getresponse();data=json.load(r);assert r.status==200 and data['verification_stages'] in (0,6)
print(json.dumps(data))"""
    return json.loads(command(['docker', 'exec', '-i', container['Id'], 'python', '-'], input=script, timeout=20))


def ensure_idle(state=None):
    if state is not None and (Path(state) / 'settings.json').exists():
        read_settings(state)
    try:
        container, values=api_env(state if state is not None and (Path(state) / 'settings.json').exists() else None)
    except IntegrationServiceNotFound:return
    if state is not None and not (Path(state) / 'settings.json').exists():
        raise RuntimeError('An integration API exists without matching private state; refusing to adopt it.')
    if container['State']['Running'] and values.get('SECURESPHERE_RUNNER_URL'):
        if check_runner(state).get('busy'):
            raise RuntimeError('A verification is active. Wait for completion before restarting or stopping the local profile.')


def api_request(path, method='GET', reporting=False, body=None, state=None):
    container, values = api_env(state)
    if not isinstance(path, str) or not path.startswith('/') or path.startswith('//') or any(c in path for c in '\r\n'):
        raise ValueError('Use an integration API path.')
    address = api_address(container)
    token = values['SECURESPHERE_REPORTING_TOKEN' if reporting else 'SECURESPHERE_API_KEY']
    headers = {'Authorization': 'Bearer ' + token} if reporting else {'X-API-Key': token}
    data=None
    if body is not None:
        data=json.dumps(body).encode()
        headers['Content-Type']='application/json'
    request = urllib.request.Request(address + path, method=method, headers=headers, data=data)
    try:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs): return None
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=1800) as response: return json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f'API returned HTTP {exc.code}; inspect saved runs before retrying.') from None


def verify(state):
    for attempt in range(20):
        try:
            check_runner(state);break
        except RuntimeError:
            if attempt==19:raise
            time.sleep(1)
    print('Running real source, dependency, SBOM, build, signing and image verification...', flush=True)
    result = api_request('/api/v1/pipeline/verify', method='POST',state=state)
    write_json(state / 'last-run.json', result)
    print(json.dumps({'run_id': result['pipeline_run_id'], 'status': result['status'],
        'policy_decision': result['policy_decision'],
        'stages': [{'stage': e['stage'], 'status': e['status'], 'findings': e['findings_count']} for e in result['evidence']],
        'errors': [e['stage'] for e in result.get('stage_errors', [])]}, indent=2))
    return 0 if result['status'] == 'completed' and result['policy_decision'] == 'allow' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['init','up', 'verify', 'cluster', 'deploy', 'run', 'exercise-runtime', 'status', 'doctor','stop'])
    parser.add_argument('--assessment-only',action='store_true',help='Start repository assessment without signing/build/Kubernetes provisioning.')
    parser.add_argument('--state-directory', type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    state = args.state_directory.resolve()
    if state.is_relative_to(PROJECT) or state == PROJECT.parent:
        parser.error('Private state must be a dedicated directory outside the checkout.')
    try:
        state=validate_state(state,allow_new=args.action in {'init','up'})
        from local_cluster import cluster, deploy, exercise_runtime, stop_cluster
        if args.action == 'init':initialize()
        elif args.action == 'up':
            if args.assessment_only:up_assessment(state)
            else:up(state);cluster(state)
        elif args.action=='doctor':doctor(state)
        elif args.action == 'verify': return verify(state)
        elif args.action == 'cluster':cluster(state)
        elif args.action == 'deploy':deploy(state)
        elif args.action == 'run':
            verdict=verify(state)
            if verdict:return verdict
            deploy(state)
        elif args.action == 'exercise-runtime':exercise_runtime(state)
        elif args.action == 'status':
            summary=api_request('/api/v1/reporting/summary', reporting=True,state=state)
            print(json.dumps({k:summary[k] for k in ('runs','runtime_revoked_images','verification_stages','execution_mode','deployment_configured')},indent=2))
        elif args.action == 'stop':
            ensure_idle(state);stop_cluster(state);compose(state, 'stop', 'runner', 'api','prometheus','grafana')
        return 0
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

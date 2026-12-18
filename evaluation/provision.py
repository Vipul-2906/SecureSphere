"""Provision only isolated evaluation resources and preserve every raw command.

Run from the project root with Python 3.12 and a Linux Docker daemon. Credentials,
keys, wheelhouses and database state stay outside the source checkout. Existing
SecureSphere stacks, image tags, networks and volumes are never adopted.
"""
from __future__ import annotations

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
import time
import zipfile

PROJECT = Path(__file__).resolve().parents[1]
OWNER = 'securesphere-evaluation'
NETWORK = OWNER
DATABASE = OWNER + '-db'
LABELS = {'securesphere.evaluation': 'true', 'securesphere.evaluation.owner': OWNER}
POSTGRES_IMAGE = 'postgres@sha256:a3b7f434b2dc57ce85a67e171163eb8ab1a1ebcb39d27484661f26b1dfbe30d6'
VERSION = '1.0.0'
PYPI_REQUIREMENTS = ['packaging==26.3', 'Jinja2==3.1.2', 'MarkupSafe==3.0.3']


class ProvisionError(RuntimeError):
    pass


def private_write(path: Path, value: str):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ProvisionError('Private evaluation files must be regular files, not links or directories.')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding='utf-8')
    path.chmod(0o600)


def daemon_path(path: Path) -> str:
    path = path.resolve()
    if os.name == 'nt':
        if not re.fullmatch(r'[A-Za-z]:', path.drive):
            raise ProvisionError('Use a local Windows drive, not a UNC path.')
        return '/run/desktop/mnt/host/' + path.drive[0].lower() + path.as_posix()[2:]
    return str(path)


def validate_state(path: Path) -> Path:
    path = path.resolve()
    if path.is_relative_to(PROJECT) or path == PROJECT.parent or path.name in {'.securesphere-local', '.securesphere-integration'}:
        raise ProvisionError('Use a dedicated evaluation directory outside the checkout, never an existing stack state directory.')
    marker = path / 'ownership.json'
    if marker.exists():
        try:
            identity = json.loads(marker.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            raise ProvisionError('Evaluation state ownership is unreadable.') from None
        if identity.get('owner') != OWNER or identity.get('project') != str(PROJECT):
            raise ProvisionError('Private state belongs to another installation.')
    elif path.exists() and any(path.iterdir()):
        raise ProvisionError('Refusing to adopt a nonempty unowned state directory.')
    return path


class Recorder:
    def __init__(self, directory: Path):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=False)
        self.records = []
        self.secret_values = set()

    def run(self, name, arguments, *, timeout=1800, check=True, input_text=None):
        if not re.fullmatch(r'[a-z0-9-]+', name):
            raise ProvisionError('Invalid raw-log identifier.')
        number = len(self.records) + 1
        stem = f'{number:02d}-{name}'
        started = datetime.now(timezone.utc).isoformat()
        clock = time.perf_counter()
        try:
            result = subprocess.run([str(a) for a in arguments], cwd=PROJECT,
                input=input_text, capture_output=True, text=True, encoding='utf-8',
                errors='replace', timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            result = subprocess.CompletedProcess(arguments, -1, '', type(exc).__name__)
        stdout, stderr = result.stdout, result.stderr
        # Credential redaction is the only permitted alteration to raw output.
        for value in sorted(self.secret_values, key=len, reverse=True):
            if value:
                stdout = stdout.replace(value, '[REDACTED_CREDENTIAL]')
                stderr = stderr.replace(value, '[REDACTED_CREDENTIAL]')
        (self.directory / (stem + '.stdout.txt')).write_text(stdout, encoding='utf-8')
        (self.directory / (stem + '.stderr.txt')).write_text(stderr, encoding='utf-8')
        record = {'command': [str(a) for a in arguments], 'started_at_utc': started,
            'elapsed_seconds': time.perf_counter() - clock, 'returncode': result.returncode,
            'stdout_file': stem + '.stdout.txt', 'stderr_file': stem + '.stderr.txt',
            'redaction': 'known credential values only; input/environment/private files are not logged'}
        self.records.append(record)
        (self.directory / 'commands.json').write_text(json.dumps(self.records, indent=2), encoding='utf-8')
        print(json.dumps({'step': name, 'returncode': result.returncode,
                          'elapsed_seconds': record['elapsed_seconds']}), flush=True)
        if check and result.returncode:
            raise ProvisionError(f'{name} failed; inspect saved raw output in {self.directory}.')
        return result


def _owned(labels):
    return isinstance(labels, dict) and all(labels.get(key) == value for key, value in LABELS.items())


def owned_network(recorder):
    listing = recorder.run('network-list', ['docker', 'network', 'ls', '--format', '{{.Name}}']).stdout.splitlines()
    if NETWORK not in listing:
        return None
    data = json.loads(recorder.run('network-identity', ['docker', 'network', 'inspect', '--format',
        '{"id":{{json .Id}},"name":{{json .Name}},"labels":{{json .Labels}}}', NETWORK]).stdout)
    if data.get('name') != NETWORK or not _owned(data.get('labels')):
        raise ProvisionError('The evaluation network name is occupied by an unowned resource.')
    return data


def owned_database(recorder):
    listing = recorder.run('container-list', ['docker', 'ps', '--all', '--format', '{{.Names}}']).stdout.splitlines()
    if DATABASE not in listing:
        return None
    data = json.loads(recorder.run('database-identity', ['docker', 'container', 'inspect', '--format',
        '{"id":{{json .Id}},"name":{{json .Name}},"labels":{{json .Config.Labels}},"running":{{json .State.Running}}}', DATABASE]).stdout)
    if data.get('name') != '/' + DATABASE or not _owned(data.get('labels')) or not re.fullmatch(r'[a-f0-9]{64}', data.get('id', '')):
        raise ProvisionError('The evaluation database name is occupied by an unowned resource.')
    return data


def image_id(recorder, reference):
    result = recorder.run('image-id', ['docker', 'image', 'inspect', '--format', '{{.Id}}', reference], timeout=60)
    value = result.stdout.strip()
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', value):
        raise ProvisionError('Docker did not return an immutable image ID.')
    return value


def run_container_prefix(user, *, network='none'):
    arguments = ['docker', 'run', '--rm', '--network', network, '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true', '--user', user,
        '--tmpfs', '/tmp:rw,noexec,nosuid,size=512m,mode=1777', '--env', 'HOME=/tmp']
    for key, value in LABELS.items():
        arguments += ['--label', key + '=' + value]
    return arguments


def _wheel_inventory(directory):
    return [{'file': path.name, 'bytes': path.stat().st_size,
             'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
            for path in sorted(directory.glob('*.whl'))]


def unpack_wheels(source, destination):
    destination.mkdir(parents=True, exist_ok=True)
    for wheel in sorted(source.glob('*.whl')):
        with zipfile.ZipFile(wheel) as archive:
            for info in archive.infolist():
                path = Path(info.filename)
                if path.is_absolute() or '..' in path.parts or '\\' in info.filename or info.file_size > 16 * 1024 * 1024:
                    raise ProvisionError('Downloaded wheel contains an unsafe entry.')
                target = destination / path
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.read(info))


def provision(state, raw_root):
    state = validate_state(state)
    raw = raw_root / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    recorder = Recorder(raw)
    platform = json.loads(recorder.run('docker-platform', ['docker', 'info', '--format',
        '{"os":{{json .OSType}},"architecture":{{json .Architecture}},"version":{{json .ServerVersion}}}']).stdout)
    if platform['os'] != 'linux':
        raise ProvisionError('Docker must run Linux containers.')
    # Read all ownership metadata before creating state/resources or changing images.
    network = owned_network(recorder)
    database = owned_database(recorder)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == 'nt':
        owner = recorder.run('windows-owner', ['whoami'], timeout=30).stdout.strip()
        recorder.run('state-acl', ['icacls', state, '/inheritance:r', '/grant:r', owner + ':(OI)(CI)F', 'SYSTEM:(OI)(CI)F'], timeout=30)
        user = '10001:0'
    else:
        user = f'{os.getuid()}:{Path("/var/run/docker.sock").stat().st_gid}'
    private_write(state / 'ownership.json', json.dumps({'owner': OWNER, 'project': str(PROJECT)}, indent=2))
    credentials_file = state / 'credentials.json'
    if credentials_file.exists():
        credentials = json.loads(credentials_file.read_text(encoding='utf-8'))
    else:
        if database:
            raise ProvisionError('An evaluation database exists without matching private credentials; refusing to reset it.')
        credentials = {key: secrets.token_hex(32) for key in ('admin_password', 'app_password', 'cosign_password')}
        private_write(credentials_file, json.dumps(credentials, indent=2))
    if (not isinstance(credentials, dict) or set(credentials) != {'admin_password', 'app_password', 'cosign_password'}
            or not all(isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) for value in credentials.values())):
        raise ProvisionError('Evaluation credentials are invalid; existing credentials will not be reset.')
    recorder.secret_values.update(credentials.values())
    admin_url = f'postgresql+psycopg://postgres:{credentials["admin_password"]}@{DATABASE}:5432/securesphere'
    app_url = f'postgresql+psycopg://securesphere_app:{credentials["app_password"]}@{DATABASE}:5432/securesphere'
    recorder.secret_values.update((admin_url, app_url))
    private_write(state / 'database.env', 'POSTGRES_DB=securesphere\nPOSTGRES_PASSWORD=' + credentials['admin_password']
        + '\nSECURESPHERE_DB_APP_PASSWORD=' + credentials['app_password'] + '\n')
    private_write(state / 'migrate.env', 'PYTHONPATH=/app\nSECURESPHERE_DATABASE_URL=' + admin_url + '\n')
    private_write(state / 'controller.env', 'SECURESPHERE_DATABASE_URL=' + app_url + '\nCOSIGN_PASSWORD=' + credentials['cosign_password'] + '\n')
    private_write(state / 'signing.env', 'COSIGN_PASSWORD=' + credentials['cosign_password'] + '\n')
    if network is None:
        args = ['docker', 'network', 'create']
        for key, value in LABELS.items():args += ['--label', key + '=' + value]
        recorder.run('create-network', [*args, NETWORK])
    if database is None:
        present = recorder.run('postgres-image-present', ['docker', 'image', 'inspect', '--format', '{{.Id}}', POSTGRES_IMAGE], timeout=60, check=False)
        if present.returncode:
            recorder.run('pull-postgres-digest', ['docker', 'pull', POSTGRES_IMAGE])
        args = ['docker', 'run', '--detach', '--name', DATABASE, '--network', NETWORK,
            '--env-file', state / 'database.env', '--memory', '512m', '--cpus', '1', '--pids-limit', '128',
            '--tmpfs', '/var/lib/postgresql/data:rw,nosuid,size=512m', '--mount',
            f'type=bind,source={PROJECT / "backend/db-init.sh"},target=/docker-entrypoint-initdb.d/10-app-role.sh,readonly']
        for key, value in LABELS.items():args += ['--label', key + '=' + value]
        recorder.run('create-database', [*args, POSTGRES_IMAGE])
        database = owned_database(recorder)
    elif not database['running']:
        recorder.run('start-owned-database', ['docker', 'start', database['id']])
    for attempt in range(40):
        ready = recorder.run('database-ready', ['docker', 'exec', database['id'], 'pg_isready', '-U', 'postgres', '-d', 'securesphere'], timeout=15, check=False)
        if ready.returncode == 0:break
        time.sleep(1)
    else:raise ProvisionError('Evaluation PostgreSQL did not become ready.')

    names = {key: OWNER + '-' + key.replace('_', '-') + ':' + VERSION for key in ('api', 'controller', 'builder', 'runtime', 'runtime_base', 'vulnerable_runtime')}
    recorder.run('build-api', ['docker', 'build', '--tag', names['api'], '--file', 'Dockerfile', '.'])
    recorder.run('build-controller', ['docker', 'build', '--tag', names['controller'], '--build-arg', 'API_IMAGE=' + names['api'], '--file', 'build/controller.Dockerfile', '.'])
    api = image_id(recorder, names['api'])
    controller = image_id(recorder, names['controller'])
    recorder.run('migrate-evaluation-db', [*run_container_prefix(user, network=NETWORK), '--env-file', state / 'migrate.env', api, 'alembic', 'upgrade', 'head'])
    recorder.run('check-evaluation-schema', [*run_container_prefix(user, network=NETWORK), '--env-file', state / 'migrate.env', api, 'alembic', 'check'])
    wheelhouse = state / 'wheelhouse';wheelhouse.mkdir(exist_ok=True)
    recorder.run('download-builder-wheels', [*run_container_prefix(user, network='bridge'), '--mount',
        f'type=bind,source={wheelhouse},target=/wheels', '--entrypoint', 'python', api, '-m', 'pip', 'download',
        '--disable-pip-version-check', '--no-deps', '--only-binary=:all:', '--dest', '/wheels', *PYPI_REQUIREMENTS])
    builder_context = state / 'builder-context';(builder_context / 'evaluation').mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PROJECT / 'evaluation/build_profile.py', builder_context / 'evaluation/build_profile.py')
    shutil.copytree(wheelhouse, builder_context / 'wheels', dirs_exist_ok=True)
    recorder.run('build-evaluation-builder', ['docker', 'build', '--tag', names['builder'], '--file', PROJECT / 'evaluation/builder.Dockerfile', builder_context])
    recorder.run('build-runtime-base', ['docker', 'build', '--tag', names['runtime_base'], '--file', 'runtime/Dockerfile', '.'])
    recorder.run('build-clean-runtime', ['docker', 'build', '--tag', names['runtime'], '--build-arg', 'RUNTIME_BASE=' + names['runtime_base'], '--file', 'evaluation/runtime.Dockerfile', '.'])
    runtime = image_id(recorder, names['runtime'])
    architecture = recorder.run('runtime-architecture', ['docker', 'image', 'inspect', '--format', '{{.Architecture}}', runtime], timeout=60).stdout.strip()
    musl = {'amd64': 'musllinux_1_2_x86_64', 'arm64': 'musllinux_1_2_aarch64'}.get(architecture)
    if not musl:raise ProvisionError('The controlled runtime supports only the explicitly provisioned Linux architectures.')
    runtime_wheels = state / 'image-wheelhouse';runtime_wheels.mkdir(exist_ok=True)
    recorder.run('download-runtime-wheels', [*run_container_prefix(user, network='bridge'), '--mount',
        f'type=bind,source={runtime_wheels},target=/wheels', '--entrypoint', 'python', api, '-m', 'pip', 'download',
        '--disable-pip-version-check', '--no-deps', '--only-binary=:all:', '--platform', musl,
        '--python-version', '3.12', '--implementation', 'cp', '--abi', 'cp312', '--dest', '/wheels', 'Django==2.2'])
    vulnerable_context = state / 'image-vulnerable-context'
    unpack_wheels(runtime_wheels, vulnerable_context / 'runtime-packages')
    recorder.run('build-vulnerable-runtime', ['docker', 'build', '--tag', names['vulnerable_runtime'], '--build-arg',
        'RUNTIME_BASE=' + names['runtime'], '--file', PROJECT / 'evaluation/vulnerable-runtime.Dockerfile', vulnerable_context])
    inventory = {'builder_wheels': _wheel_inventory(wheelhouse), 'runtime_wheels': _wheel_inventory(runtime_wheels)}
    (raw / 'downloaded-wheel-identities.json').write_text(json.dumps(inventory, indent=2), encoding='utf-8')
    cache = state / 'cache';cache.mkdir(exist_ok=True)
    recorder.run('download-trivy-db', [*run_container_prefix(user, network='bridge'), '--mount',
        f'type=bind,source={cache},target=/cache', '--entrypoint', 'trivy', api, 'image', '--download-db-only', '--cache-dir', '/cache', '--disable-telemetry', '--no-progress'])
    metadata = cache / 'db/metadata.json'
    shutil.copyfile(metadata, raw / 'trivy-db-metadata.json')
    db_hash = hashlib.sha256()
    with (cache / 'db/trivy.db').open('rb') as stream:
        while chunk := stream.read(1024 * 1024):db_hash.update(chunk)
    (raw / 'trivy-db-sha256.txt').write_text(db_hash.hexdigest() + '\n', encoding='ascii')
    signing = state / 'signing';signing.mkdir(exist_ok=True)
    if any(path.is_symlink() for path in signing.iterdir()):
        raise ProvisionError('Evaluation signing material must not contain symbolic links.')
    if (signing / 'cosign.key').exists() != (signing / 'cosign.pub').exists():
        raise ProvisionError('An incomplete signing identity exists; it will not be replaced automatically.')
    if not (signing / 'cosign.key').exists():
        recorder.run('generate-evaluation-key', [*run_container_prefix(user), '--env-file', state / 'signing.env', '--mount',
            f'type=bind,source={signing},target=/keys', '--workdir', '/keys', '--entrypoint', 'cosign', api, 'generate-key-pair'])
    for path in signing.iterdir():
        if path.is_file():path.chmod(0o600)
    config = {'schema_version': 1, 'work_root': daemon_path(state), 'network': NETWORK,
        'controller_user': user, 'builder_image': image_id(recorder, names['builder']),
        'runtime_image': runtime, 'vulnerable_runtime_image': image_id(recorder, names['vulnerable_runtime']),
        'api_image': api, 'scanner_image': api, 'controller_image': controller,
        'trivy_cache': daemon_path(cache), 'private_key': daemon_path(signing / 'cosign.key'),
        'public_key': daemon_path(signing / 'cosign.pub'), 'database_container': DATABASE}
    private_write(state / 'config.json', json.dumps(config, indent=2))
    public = {'schema_version': 1, 'status': 'provisioned', 'state_directory': str(state),
        'image_ids': {key: value for key, value in config.items() if key.endswith('_image')},
        'trivy_database_sha256': db_hash.hexdigest(), 'raw_directory': str(raw.relative_to(PROJECT)),
        'existing_stacks_modified': False, 'notes': 'Vulnerable image presence/severity is not assumed; experiments must record actual Trivy findings.'}
    (raw / 'summary.json').write_text(json.dumps(public, indent=2), encoding='utf-8')
    print(json.dumps(public, indent=2), flush=True)
    return config


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=PROJECT.parent / '.securesphere-evaluation')
    parser.add_argument('--raw-root', type=Path, default=PROJECT / 'docs/evaluation/raw/provisioning')
    args = parser.parse_args(argv)
    if sys.version_info < (3, 12):parser.error('Python 3.12 or later is required.')
    try:
        provision(args.state, args.raw_root.resolve())
        return 0
    except (ProvisionError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

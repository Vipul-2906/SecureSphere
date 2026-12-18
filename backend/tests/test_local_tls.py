"""Real OpenSSL local runner certificate renewal, without Docker or private state."""
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess

import pytest


@pytest.fixture(scope='module')
def tls_launcher():
    filename = Path(__file__).resolve().parents[2] / 'deployment/local_stack.py'
    spec = importlib.util.spec_from_file_location('securesphere_local_tls_test', filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.openssl_path()
    except RuntimeError:
        pytest.skip('OpenSSL is required for real local TLS integration checks')
    return module


@pytest.fixture(scope='module')
def tls_baseline(tls_launcher, tmp_path_factory):
    directory = tmp_path_factory.mktemp('runner-tls-baseline')
    tls_launcher.prepare_runner_tls(directory)
    return directory


@pytest.fixture
def tls_state(tls_baseline, tmp_path):
    directory = tmp_path / 'private-state'
    shutil.copytree(tls_baseline, directory)
    return directory


def openssl(module, directory, *arguments):
    result = subprocess.run([module.openssl_path(), *map(str, arguments)], cwd=directory,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, 'OpenSSL certificate verification failed'
    return result.stdout.strip()


def identities(directory):
    return {str(path.relative_to(directory)): path.read_bytes()
            for folder in ('pki', 'runner-tls', 'api-tls') for path in (directory / folder).iterdir()
            if path.suffix in ('.key', '.crt')}


def verify_identities(module, directory):
    ca = directory / 'pki'
    openssl(module, ca, 'verify', '-CAfile', 'ca.crt', '-purpose', 'sslserver', '-verify_hostname', 'runner', 'server.crt')
    openssl(module, ca, 'verify', '-CAfile', 'ca.crt', '-purpose', 'sslclient', 'client.crt')
    for certificate in ('ca.crt', 'client.crt', 'server.crt'):
        openssl(module, ca, 'x509', '-in', certificate, '-checkend', str(7 * 86400), '-noout')
    for name, folder in (('client', 'api-tls'), ('server', 'runner-tls')):
        for filename in (name + '.key', name + '.crt', 'ca.crt'):
            assert (directory / folder / filename).read_bytes() == (ca / filename).read_bytes()


def test_fresh_real_runner_identities_have_server_client_purposes_and_matching_token(tls_launcher, tls_baseline):
    verify_identities(tls_launcher, tls_baseline)
    token = (tls_baseline / 'api-tls/runner.token').read_text()
    assert re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token)
    assert (tls_baseline / 'runner-tls/runner.token').read_text() == token


def test_reconcile_preserves_healthy_certificates_token_and_unrelated_private_files(tls_launcher, tls_state):
    before = identities(tls_state)
    token = (tls_state / 'api-tls/runner.token').read_bytes()
    unrelated = tls_state / 'operator-owned.key'
    unrelated.write_bytes(b'Unrelated private state must remain untouched')
    tls_launcher.prepare_runner_tls(tls_state)
    assert identities(tls_state) == before
    assert (tls_state / 'api-tls/runner.token').read_bytes() == token
    assert unrelated.read_bytes() == b'Unrelated private state must remain untouched'


def test_real_short_lived_certificate_renews_before_last_seven_days(tls_launcher, tls_state):
    ca = tls_state / 'pki'
    openssl(tls_launcher, ca, 'x509', '-req', '-in', 'client.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
            '-CAcreateserial', '-out', 'client.crt', '-days', '1', '-extfile', 'client.ext')
    shutil.copyfile(ca / 'client.crt', tls_state / 'api-tls/client.crt')
    old_ca = (ca / 'ca.crt').read_bytes()
    token = (tls_state / 'api-tls/runner.token').read_bytes()
    tls_launcher.prepare_runner_tls(tls_state)
    assert (ca / 'ca.crt').read_bytes() != old_ca
    assert (tls_state / 'api-tls/runner.token').read_bytes() == token
    verify_identities(tls_launcher, tls_state)


def test_missing_mounted_certificate_repairs_existing_directories(tls_launcher, tls_state):
    (tls_state / 'api-tls/client.crt').unlink()
    tls_launcher.prepare_runner_tls(tls_state)
    verify_identities(tls_launcher, tls_state)


@pytest.mark.parametrize('damage', ['missing', 'invalid'])
def test_reconcile_repairs_one_token_from_valid_counterpart_without_renewal(tls_launcher, tls_state, damage):
    before = identities(tls_state)
    expected = (tls_state / 'runner-tls/runner.token').read_bytes()
    target = tls_state / 'api-tls/runner.token'
    if damage == 'missing':
        target.unlink()
    else:
        target.write_text('invalid')
    tls_launcher.prepare_runner_tls(tls_state)
    assert identities(tls_state) == before
    assert target.read_bytes() == expected


def test_invalid_both_tokens_are_replaced_with_one_strong_credential(tls_launcher, tls_state):
    for folder in ('api-tls', 'runner-tls'):
        (tls_state / folder / 'runner.token').write_text('invalid')
    tls_launcher.prepare_runner_tls(tls_state)
    token = (tls_state / 'api-tls/runner.token').read_text()
    assert re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token)
    assert (tls_state / 'runner-tls/runner.token').read_text() == token


def test_known_tls_path_directory_is_rejected_without_touching_other_files(tls_launcher, tls_state):
    target = tls_state / 'api-tls/client.key'
    target.unlink()
    target.mkdir()
    before = (tls_state / 'pki/ca.crt').read_bytes()
    with pytest.raises(ValueError, match='regular private files'):
        tls_launcher.prepare_runner_tls(tls_state)
    assert (tls_state / 'pki/ca.crt').read_bytes() == before and target.is_dir()

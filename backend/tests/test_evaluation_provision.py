"""Evaluation setup refuses foreign resources before any mutation."""
import importlib.util
import json
from pathlib import Path
import subprocess
import zipfile

import pytest


@pytest.fixture
def provision():
    path = Path(__file__).resolve().parents[2] / 'evaluation/provision.py'
    spec = importlib.util.spec_from_file_location('evaluation_provision_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fresh_dedicated_state_is_accepted_without_creation(provision, tmp_path):
    state = tmp_path / 'new-evaluation'
    assert provision.validate_state(state) == state.resolve()
    assert not state.exists()


@pytest.mark.parametrize('name', ['.securesphere-local', '.securesphere-integration'])
def test_legacy_state_is_never_adopted(provision, tmp_path, name):
    state = tmp_path / name
    state.mkdir()
    sentinel = state / 'existing.key'
    sentinel.write_bytes(b'preserve-existing-private-state')
    with pytest.raises(provision.ProvisionError):
        provision.validate_state(state)
    assert sentinel.read_bytes() == b'preserve-existing-private-state'


def test_nonempty_unowned_state_is_rejected(provision, tmp_path):
    state = tmp_path / 'unknown-state'
    state.mkdir()
    sentinel = state / 'keep.txt'
    sentinel.write_text('untouched')
    with pytest.raises(provision.ProvisionError):
        provision.validate_state(state)
    assert sentinel.read_text() == 'untouched'


@pytest.mark.parametrize('owner,project', [('securesphere', 'same'), ('same', 'other')])
def test_foreign_evaluation_identity_is_rejected(provision, tmp_path, owner, project):
    state = tmp_path / 'claimed-state'
    state.mkdir()
    marker = {'owner': provision.OWNER if owner == 'same' else owner,
              'project': str(provision.PROJECT) if project == 'same' else str(tmp_path)}
    (state / 'ownership.json').write_text(json.dumps(marker))
    with pytest.raises(provision.ProvisionError):
        provision.validate_state(state)


def test_matching_evaluation_identity_can_resume(provision, tmp_path):
    state = tmp_path / 'claimed-state'
    state.mkdir()
    (state / 'ownership.json').write_text(json.dumps({'owner': provision.OWNER, 'project': str(provision.PROJECT)}))
    assert provision.validate_state(state) == state.resolve()


@pytest.mark.parametrize('labels', [None, {}, {'securesphere.evaluation': 'true'},
    {'securesphere.evaluation': 'true', 'securesphere.evaluation.owner': 'securesphere'}])
def test_both_evaluation_ownership_labels_are_required(provision, labels):
    assert not provision._owned(labels)


class FakeRecorder:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.commands = []
    def run(self, name, arguments, **kwargs):
        self.commands.append(arguments)
        return subprocess.CompletedProcess(arguments, 0, next(self.responses), '')


@pytest.mark.parametrize('foreign', ['labels', 'id', 'name'])
def test_named_database_is_not_sufficient_to_authorize_use(provision, foreign):
    item = {'id': 'a' * 64, 'name': '/' + provision.DATABASE, 'labels': provision.LABELS, 'running': True}
    if foreign == 'labels':item['labels'] = {'securesphere.evaluation': 'true'}
    elif foreign == 'id':item['id'] = 'not-a-container-id'
    else:item['name'] = '/securesphere-db-1'
    recorder = FakeRecorder([provision.DATABASE + '\n', json.dumps(item)])
    with pytest.raises(provision.ProvisionError):
        provision.owned_database(recorder)
    assert all(command[1] in {'ps', 'container'} for command in recorder.commands)


def test_own_database_returns_verified_full_identity(provision):
    item = {'id': 'a' * 64, 'name': '/' + provision.DATABASE, 'labels': provision.LABELS, 'running': True}
    recorder = FakeRecorder([provision.DATABASE, json.dumps(item)])
    assert provision.owned_database(recorder) == item


def test_foreign_network_is_rejected_without_creation(provision):
    recorder = FakeRecorder([provision.NETWORK, json.dumps({'id': 'b' * 64, 'name': provision.NETWORK,
        'labels': {'securesphere.evaluation.owner': 'securesphere'}})])
    with pytest.raises(provision.ProvisionError):
        provision.owned_network(recorder)
    assert all('create' not in command for command in recorder.commands)


def test_private_directory_cannot_be_overwritten_as_file(provision, tmp_path):
    target = tmp_path / 'credentials.json'
    target.mkdir()
    with pytest.raises(provision.ProvisionError):
        provision.private_write(target, 'do-not-write')
    assert target.is_dir()


def test_raw_command_logs_redact_credentials_and_do_not_store_stdin(provision, tmp_path, monkeypatch):
    secret = 'evaluation-test-private-value'
    def execute(arguments, **kwargs):
        return subprocess.CompletedProcess(arguments, 0, 'normal\n' + secret, secret + '\n')
    monkeypatch.setattr(provision.subprocess, 'run', execute)
    recorder = provision.Recorder(tmp_path / 'raw')
    recorder.secret_values.add(secret)
    recorder.run('test-output', ['example', '--version'], input_text='private-input-not-for-logs')
    text = '\n'.join(path.read_text() for path in recorder.directory.iterdir())
    assert secret not in text and 'private-input-not-for-logs' not in text
    assert '[REDACTED_CREDENTIAL]' in text and 'normal' in text


def test_unsafe_wheel_entry_cannot_escape_state(provision, tmp_path):
    wheels = tmp_path / 'wheels';wheels.mkdir()
    with zipfile.ZipFile(wheels / 'unsafe.whl', 'w') as archive:
        archive.writestr('../escape.py', 'bad')
    with pytest.raises(provision.ProvisionError):
        provision.unpack_wheels(wheels, tmp_path / 'packages')
    assert not (tmp_path / 'escape.py').exists()

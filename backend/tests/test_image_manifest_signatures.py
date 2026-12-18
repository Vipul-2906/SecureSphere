"""Real operator-key manifest signatures and malicious archive boundaries."""
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

import pytest

from app.services import container_verifier as container, signing_verifier as signing


def image_archive(path, *, legacy=False, corrupt=False, ambiguous=False):
    config = signing._canonical({'architecture': 'amd64', 'os': 'linux', 'rootfs': {'type': 'layers', 'diff_ids': []}})
    config_digest = 'sha256:' + hashlib.sha256(config).hexdigest()
    manifest = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
        'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': config_digest, 'size': len(config)},
        'layers': [], 'annotations': {'unit-only': 'original'}}
    data = signing._canonical(manifest);digest = 'sha256:' + hashlib.sha256(data).hexdigest()
    descriptors = [{'mediaType': manifest['mediaType'], 'digest': digest, 'size': len(data)}]
    files = {'blobs/sha256/' + config_digest[7:]: config,
             'manifest.json': signing._canonical([{'Config': 'blobs/sha256/' + config_digest[7:], 'Layers': []}])}
    if not legacy:
        files['blobs/sha256/' + digest[7:]] = data + b' ' if corrupt else data
        if ambiguous:
            other = signing._canonical({**manifest, 'annotations': {'unit-only': 'another'}})
            other_digest = 'sha256:' + hashlib.sha256(other).hexdigest()
            descriptors.append({'mediaType': manifest['mediaType'], 'digest': other_digest, 'size': len(other)})
            files['blobs/sha256/' + other_digest[7:]] = other
        files['index.json'] = signing._canonical({'schemaVersion': 2, 'manifests': descriptors})
    with tarfile.open(path, 'w') as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name);info.size = len(content);archive.addfile(info, io.BytesIO(content))
    return config_digest, digest, data


def test_export_identity_and_signature_subject_are_exact_original_manifest_bytes(tmp_path):
    archive = tmp_path / 'image.tar';config, digest, data = image_archive(archive)
    assert container._archive_manifest(archive) == (config, digest, data)
    assert container._archive_identity(archive) == (config, digest)


@pytest.mark.parametrize('failure', ['corrupt', 'ambiguous'])
def test_exported_manifest_hash_or_ambiguous_platform_identity_is_rejected(tmp_path, failure):
    archive = tmp_path / 'image.tar';image_archive(archive, **{failure: True})
    with pytest.raises(container.ContainerVerificationError):container._archive_manifest(archive)


@pytest.fixture(scope='session')
def image_signature_keys(tmp_path_factory):
    executable = os.environ.get('SECURESPHERE_TEST_COSIGN') or shutil.which('cosign')
    if not executable:pytest.skip('Pinned Cosign required for actual image-signature integration checks')
    root = tmp_path_factory.mktemp('image-signature-keys')
    environment = os.environ.copy();environment['COSIGN_PASSWORD'] = 'ephemeral-image-signature-unit-only'
    for name in ('trusted', 'other'):
        subprocess.run([executable, 'generate-key-pair', '--output-key-prefix', str(root / name)],
            env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
    return executable, root


@pytest.fixture
def signed_image_manifest(tmp_path, monkeypatch, image_signature_keys):
    executable, keys = image_signature_keys
    monkeypatch.setenv('COSIGN_PASSWORD', 'ephemeral-image-signature-unit-only')
    monkeypatch.setenv('SECURESPHERE_SIGNING_ENABLED', 'true')
    monkeypatch.setenv('SECURESPHERE_SIGNING_KEY', str(keys / 'trusted.key'))
    monkeypatch.setenv('SECURESPHERE_SIGNING_PUBLIC_KEY', str(keys / 'trusted.pub'))
    monkeypatch.setenv('SECURESPHERE_COSIGN', executable)
    archive = tmp_path / 'image.tar';config_digest, digest, _ = image_archive(archive)
    directory = tmp_path / 'signed';directory.mkdir()
    trust = signing.TrustConfig(keys / 'trusted.pub', executable)
    evidence = container._sign_image_manifest(archive, directory, trust=trust, expected_manifest_digest=digest,
        expected_config_digest=config_digest, artifact_directory=tmp_path / 'artifacts')
    return directory, trust, config_digest, digest, evidence


def test_real_manifest_signature_is_public_key_only_and_explicitly_local(signed_image_manifest, monkeypatch):
    directory, trust, config_digest, digest, evidence = signed_image_manifest
    monkeypatch.delenv('COSIGN_PASSWORD');monkeypatch.delenv('SECURESPHERE_SIGNING_KEY')
    observed = container.verify_image_manifest_signature(directory, trust=trust,
        expected_manifest_digest=digest, expected_config_digest=config_digest)
    assert observed == evidence
    assert observed['status'] == 'verified' and observed['subject']['digest'] == digest
    assert observed['subject']['config_digest'] == config_digest
    assert observed['scope'] == 'detached_local_oci_manifest'
    assert observed['registry_signature_verified'] is observed['keyless_identity_verified'] is False
    assert observed['transparency_log_verified'] is False
    assert not any(path.suffix == '.key' for path in directory.iterdir())


@pytest.mark.parametrize('attack', ['changed_bytes', 'changed_bytes_and_expected_digest', 'wrong_config', 'missing_bundle', 'changed_signature'])
def test_real_manifest_signature_rejects_tampered_or_unbound_subjects(signed_image_manifest, attack):
    directory, trust, config_digest, digest, _ = signed_image_manifest
    if attack.startswith('changed_bytes'):
        path = directory / container.IMAGE_MANIFEST
        changed = path.read_bytes() + b' ';path.write_bytes(changed)
        if attack == 'changed_bytes_and_expected_digest':digest = 'sha256:' + hashlib.sha256(changed).hexdigest()
    elif attack == 'wrong_config':config_digest = 'sha256:' + 'f'*64
    elif attack == 'missing_bundle':(directory / container.IMAGE_SIGNATURE).unlink()
    else:
        path = directory / container.IMAGE_SIGNATURE;bundle = json.loads(path.read_bytes())
        bundle['messageSignature']['signature'] = 'YWx0ZXJlZA=='
        path.write_text(json.dumps(bundle))
    with pytest.raises(signing.ArtifactRejected):
        container.verify_image_manifest_signature(directory, trust=trust,
            expected_manifest_digest=digest, expected_config_digest=config_digest)


def test_final_manifest_trust_is_independent_of_the_signer_config(signed_image_manifest, image_signature_keys):
    directory, trust, config_digest, digest, _ = signed_image_manifest
    other = signing.TrustConfig(image_signature_keys[1] / 'other.pub', trust.cosign_path)
    with pytest.raises(signing.ArtifactRejected, match='signature_or_attestation_not_trusted'):
        container.verify_image_manifest_signature(directory, trust=other,
            expected_manifest_digest=digest, expected_config_digest=config_digest)


def test_requested_image_signature_cannot_fall_back_to_legacy_export(signed_image_manifest, tmp_path):
    _, trust, config_digest, digest, _ = signed_image_manifest
    archive = tmp_path / 'legacy.tar';image_archive(archive, legacy=True)
    output = tmp_path / 'legacy-output';output.mkdir()
    with pytest.raises(signing.ArtifactRejected, match='final_oci_manifest_unavailable_or_changed'):
        container._sign_image_manifest(archive, output, trust=trust, expected_manifest_digest=digest,
            expected_config_digest=config_digest, artifact_directory=tmp_path / 'artifacts')
    assert list(output.iterdir()) == []


def test_requested_image_signature_cannot_fall_back_to_disabled_signing(tmp_path, monkeypatch):
    monkeypatch.setenv('SECURESPHERE_SIGNING_ENABLED', 'false')
    with pytest.raises(signing.SigningVerificationError, match='requires an enabled'):
        container._sign_image_manifest(tmp_path / 'unused.tar', tmp_path, trust=signing.TrustConfig(tmp_path / 'trusted.pub'),
            expected_manifest_digest='sha256:'+'a'*64, expected_config_digest='sha256:'+'b'*64,
            artifact_directory=tmp_path / 'artifacts')


@pytest.mark.parametrize('enabled', ['true', 'false', 'invalid'])
def test_final_image_signing_is_an_explicit_strict_container_option(tmp_path, monkeypatch, enabled):
    for name, value in {'SECURESPHERE_CONTAINER_ENABLED': 'true', 'SECURESPHERE_RUNTIME_BASE': 'sha256:'+'a'*64,
        'SECURESPHERE_TRIVY_IMAGE': 'sha256:'+'b'*64, 'SECURESPHERE_TRIVY_CACHE': str(tmp_path / 'cache'),
        'SECURESPHERE_IMAGE_OUTPUT_ROOT': str(tmp_path / 'images'), 'SECURESPHERE_IMAGE_SIGNING_ENABLED': enabled}.items():
        monkeypatch.setenv(name, value)
    if enabled == 'invalid':
        with pytest.raises(container.ContainerVerificationError):container.get_container_config()
    else:assert container.get_container_config().image_signing_enabled is (enabled == 'true')

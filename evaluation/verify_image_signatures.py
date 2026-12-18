"""Run actual offline final-OCI-manifest signature checks in fresh private state.

Only inspects/exports a cached immutable image; no existing stack is changed.
Public proof is saved separately from newly generated encrypted private keys.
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
import sys

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'backend'))
from app.services import container_verifier as container, signing_verifier as signing
from run_experiments import Recorder, RecordedSubprocess, write_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='Already cached immutable sha256 image ID; never a tag.')
    parser.add_argument('--state', type=Path, default=PROJECT.parent / '.securesphere-phase2-image-signature')
    parser.add_argument('--cosign', default=str(PROJECT.parent / '.verification/tools/cosign-windows-amd64.exe'))
    args = parser.parse_args(argv)
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', args.image):parser.error('An immutable image ID is required.')
    state = args.state.resolve()
    if (state.parent != PROJECT.parent or state.name != '.securesphere-phase2-image-signature'
            or state.exists()):
        parser.error('Use the fresh dedicated sibling .securesphere-phase2-image-signature directory; existing state is never adopted.')
    raw = PROJECT / 'docs/evaluation/raw/phase2/image-signature' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    recorder = Recorder(raw)
    state.mkdir(mode=0o700)
    # Remove inherited Windows access before writing any private values. The
    # disposable key/password files inherit only current-user and SYSTEM access.
    if os.name == 'nt':
        owner = recorder.command(['whoami'], timeout=30).stdout.decode('utf-8').strip()
        recorder.command(['icacls', str(state), '/inheritance:r', '/grant:r',
                          owner + ':(OI)(CI)F', 'SYSTEM:(OI)(CI)F'], timeout=30)
    write_json(state / 'ownership.json', {'owner': 'securesphere-phase2-image-signature',
                                         'project': str(PROJECT), 'schema_version': 1})
    password = secrets.token_hex(32)
    private_env = state / 'signing.env'
    private_env.write_text('COSIGN_PASSWORD=' + password + '\n', encoding='utf-8');private_env.chmod(0o600)
    os.environ['COSIGN_PASSWORD'] = password
    # All following native commands retain their real stdout/stderr and exit
    # codes. Environment values and private-key file contents are never logged.
    original_process = signing.subprocess
    signing.subprocess = RecordedSubprocess(original_process, recorder, signing.__name__)
    try:
        recorder.command([args.cosign, 'version', '--json'])
        for name in ('trusted', 'other'):
            recorder.command([args.cosign, 'generate-key-pair', '--output-key-prefix', str(state / name)], env=os.environ.copy())
        inspection = json.loads(recorder.command(['docker', 'image', 'inspect', '--format',
            '{"id":{{json .Id}},"size":{{json .Size}}}', args.image]).stdout)
        if inspection['id'] != args.image or inspection['size'] > 256*1024*1024:
            raise ValueError('The cached proof image must match its immutable ID and be at most 256 MiB.')
        archive = state / 'image.tar'
        recorder.command(['docker', 'image', 'save', '--output', str(archive), args.image])
        config_digest, manifest_digest, manifest_bytes = container._archive_manifest(archive)
        if not manifest_bytes:raise ValueError('The daemon did not export an OCI manifest; signing is unavailable, not passed.')
        output = state / 'signed';output.mkdir()
        os.environ.update(SECURESPHERE_SIGNING_ENABLED='true', SECURESPHERE_SIGNING_KEY=str(state / 'trusted.key'),
                          SECURESPHERE_SIGNING_PUBLIC_KEY=str(state / 'trusted.pub'), SECURESPHERE_COSIGN=args.cosign)
        trust = signing.TrustConfig(state / 'trusted.pub', args.cosign)
        signed = container._sign_image_manifest(archive, output, trust=trust,
            expected_manifest_digest=manifest_digest, expected_config_digest=config_digest, artifact_directory=state / 'no-artifacts')
        # Public-key verification must work independently of any private key or
        # password being configured at the verification boundary.
        for key in ('SECURESPHERE_SIGNING_KEY', 'COSIGN_PASSWORD'):os.environ.pop(key, None)
        verified = container.verify_image_manifest_signature(output, trust=trust,
            expected_manifest_digest=manifest_digest, expected_config_digest=config_digest)
        rejections = []
        def reject(label, directory, verifier_trust, digest):
            try:
                container.verify_image_manifest_signature(directory, trust=verifier_trust,
                    expected_manifest_digest=digest, expected_config_digest=config_digest)
            except signing.ArtifactRejected as exc:
                rejections.append({'case': label, 'rejected': True, 'exception_type': type(exc).__name__, 'reason': str(exc)})
            else:
                raise RuntimeError('The actual verifier incorrectly accepted controlled test: ' + label)
        altered = state / 'tampered';shutil.copytree(output, altered)
        document = json.loads(manifest_bytes)
        document.setdefault('annotations', {})['org.securesphere.controlled-test'] = 'changed after signing'
        changed = signing._canonical(document)
        (altered / container.IMAGE_MANIFEST).write_bytes(changed)
        reject('changed_manifest_expected_original_digest', altered, trust, manifest_digest)
        # Give the verifier the changed digest as well: the retained signature
        # must still fail actual Cosign verification of these different bytes.
        reject('changed_manifest_crypto_verification', altered, trust, 'sha256:' + hashlib.sha256(changed).hexdigest())
        reject('wrong_independently_configured_public_key', output,
               signing.TrustConfig(state / 'other.pub', args.cosign), manifest_digest)
        unsigned = state / 'unsigned';shutil.copytree(output, unsigned)
        (unsigned / container.IMAGE_SIGNATURE).unlink()
        reject('missing_signature_bundle', unsigned, trust, manifest_digest)
        for name in (container.IMAGE_MANIFEST, container.IMAGE_SIGNATURE):shutil.copyfile(output / name, raw / name)
        for name in ('trusted.pub', 'other.pub'):shutil.copyfile(state / name, raw / name)
        summary = {'scope': 'actual offline operator-key detached final OCI manifest signature; no registry/keyless/Kubernetes claim',
            'image_id': args.image, 'image_archive_sha256': container._file_digest(archive),
            'signed': signed, 'verified_with_public_key_only': verified, 'controlled_rejections': rejections,
            'state_owner': 'securesphere-phase2-image-signature', 'private_keys_exported': False,
            'container_verifier_source_sha256': hashlib.sha256(Path(container.__file__).read_bytes()).hexdigest()}
        write_json(raw / 'summary.json', summary)
        print(json.dumps({'raw_directory': str(raw), 'verified': verified['status'], 'controlled_rejections': len(rejections)}))
        return 0
    except Exception as exc:
        write_json(raw / 'failure.json', {'exception_type': type(exc).__name__, 'reason': str(exc)})
        raise
    finally:
        signing.subprocess = original_process
        os.environ.pop('COSIGN_PASSWORD', None)


if __name__ == '__main__':
    raise SystemExit(main())

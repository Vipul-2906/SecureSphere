"""Reproduce paired plain-CI versus real SecureSphere verification experiments.

The ordinary invocation launches a dedicated, operator-provisioned controller.
`--worker` is its internal entry point. Neither mode adopts the application's
Compose stack or database. Every trial saves its actual returned evidence,
timings and command output beneath docs/evaluation/raw (mounted as /raw).
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile
from urllib.parse import unquote, urlsplit

CODE_ROOT = Path(__file__).resolve().parent
PROFILE = ('python', '-I', '/opt/securesphere-evaluation/build_profile.py')
CSV_FIELDS = ['experiment_id', 'scenario', 'kind', 'replicate', 'method', 'outcome',
              'detected', 'caught_stage', 'gate_decision', 'reason_codes',
              'total_seconds', 'commit', 'run_id', 'raw_record']
STAGE_FIELDS = ['experiment_id', 'scenario', 'replicate', 'method', 'stage',
                'duration_seconds', 'raw_record']
SHA = re.compile(r'sha256:[a-f0-9]{64}')
BASELINE_SCRIPT = r'''
from pathlib import Path
import json, os, shutil, subprocess, sys, tarfile, time
shutil.copytree('/src', '/work/source', ignore=shutil.ignore_patterns('.git', '__pycache__'))
os.chdir('/work/source')
started=time.perf_counter()
with open('/tmp/profile.log','wb') as log:
 result=subprocess.run(['python','-I','/opt/securesphere-evaluation/build_profile.py'],
  stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
Path('/tmp/profile-status.json').write_text(json.dumps({'returncode':result.returncode,
 'profile_wall_seconds':time.perf_counter()-started}))
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|') as out:
 for p in sorted(Path('/out').rglob('*')):
  if p.is_file():out.add(p,arcname='artifacts/'+p.relative_to('/out').as_posix(),recursive=False)
 out.add('/tmp/profile.log',arcname='meta/profile.log',recursive=False)
 out.add('/tmp/profile-status.json',arcname='meta/profile-status.json',recursive=False)
'''


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def safe_text(value):
    value = str(value)
    secrets = [os.environ.get(key, '') for key in ('COSIGN_PASSWORD', 'SECURESPHERE_DATABASE_URL')]
    try:
        password = urlsplit(os.environ.get('SECURESPHERE_DATABASE_URL', '')).password
        if password:secrets.extend([password, unquote(password)])
    except ValueError:
        pass
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            value = value.replace(secret, '[REDACTED_PRIVATE_CONFIGURATION]')
    return value


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(safe_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False)) + '\n', encoding='utf-8')


class Recorder:
    def __init__(self, root):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.commands = []

    def command(self, arguments, *, cwd=None, timeout=600, binary=False, env=None, check=True):
        started = time.perf_counter()
        entry = {'argv': list(map(str, arguments)), 'cwd': str(cwd) if cwd else None,
                 'started_at': utcnow()}
        index = len(self.commands)
        try:
            result = subprocess.run(entry['argv'], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=timeout, check=False)
            entry.update(returncode=result.returncode, duration_seconds=time.perf_counter()-started)
            suffix = '.bin' if binary else '.txt'
            output = self.root / f'command-{index:03}-stdout{suffix}'
            if binary:
                output.write_bytes(result.stdout)
            else:
                output.write_text(safe_text(result.stdout.decode('utf-8', errors='replace')), encoding='utf-8')
            (self.root / f'command-{index:03}-stderr.txt').write_text(
                safe_text(result.stderr.decode('utf-8', errors='replace')), encoding='utf-8')
            entry['stdout_file'] = output.name
            entry['stderr_file'] = f'command-{index:03}-stderr.txt'
            if check and result.returncode:
                raise RuntimeError(f'Command failed with exit code {result.returncode}; see saved raw output.')
            return result
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry.update(error_type=type(exc).__name__, duration_seconds=time.perf_counter()-started)
            if isinstance(exc, subprocess.TimeoutExpired):
                # A timed-out process can already have emitted useful real
                # output. Preserve those partial bytes without inventing an
                # exit code or pretending the command completed.
                entry['output_is_partial'] = True
                for stream in ('stdout', 'stderr'):
                    content = getattr(exc, stream, None)
                    if content is None:
                        continue
                    suffix = '.bin' if binary and stream == 'stdout' else '.txt'
                    target = self.root / f'command-{index:03}-partial-{stream}{suffix}'
                    if suffix == '.bin':
                        target.write_bytes(content if isinstance(content, bytes) else content.encode('utf-8'))
                    else:
                        if isinstance(content, bytes):content = content.decode('utf-8', errors='replace')
                        target.write_text(safe_text(content), encoding='utf-8')
                    entry[stream + '_file'] = target.name
            raise
        finally:
            self.commands.append(entry)
            write_json(self.root / 'commands.json', self.commands)


def fixture_manifest():
    root = CODE_ROOT / 'fixtures'
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version') != 1 or not isinstance(manifest.get('cases'), list):
        raise ValueError('Unsupported evaluation fixture manifest.')
    return root, manifest


def materialize_fixture(fixture_root, manifest, case, destination, recorder):
    """Create an explicitly synthetic child Git repository, never inside templates."""
    destination = destination.resolve()
    if destination.exists() or destination.is_relative_to(fixture_root.resolve()):
        raise ValueError('Fixture materialization requires a new directory outside source templates.')
    destination.mkdir(parents=True)
    common = (fixture_root / manifest['common']).resolve()
    if not common.is_relative_to(fixture_root.resolve()):
        raise ValueError('Invalid common fixture path.')
    for path in sorted(common.rglob('*')):
        if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
            if path.is_symlink():
                raise ValueError('Fixture templates cannot contain symbolic links.')
            target = destination / path.relative_to(common)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    for relative, template in case.get('overlays', {}).items():
        source = (fixture_root / template).resolve()
        target = (destination / relative).resolve()
        if not source.is_relative_to(fixture_root.resolve()) or not target.is_relative_to(destination):
            raise ValueError('Fixture overlay escapes its approved directory.')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
    for mutation in case.get('mutations', []):
        if mutation['kind'] == 'seeded_secret':
            source = (fixture_root / mutation['template']).resolve()
            target = (destination / mutation['target']).resolve()
            if not source.is_relative_to(fixture_root.resolve()) or not target.is_relative_to(destination):
                raise ValueError('Fixture mutation escapes its approved directory.')
            # Deterministic, non-live test input. Only the materialized child Git
            # repository contains the complete value; logs never print it.
            dummy = 'gh' + 'p_' + hashlib.sha256(b'SecureSphere synthetic evaluation credential, not live').hexdigest()[:36]
            data = source.read_text(encoding='utf-8').replace('__SEEDED_SECRET__', dummy)
            target.write_text(data, encoding='utf-8')
    environment = os.environ.copy()
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    git = ['git', '-c', 'safe.directory=' + str(destination)]
    recorder.command([*git, 'init', '--initial-branch=main', str(destination)], env=environment)
    recorder.command([*git, '-C', str(destination), 'add', '--all'], env=environment)
    recorder.command([*git, '-C', str(destination), '-c', 'user.name=SecureSphere Evaluation Fixture',
                      '-c', 'user.email=evaluation@invalid.invalid', 'commit', '-m',
                      'Synthetic evaluation fixture: ' + case['id']], env=environment)
    commit = recorder.command([*git, '-C', str(destination), 'rev-parse', 'HEAD'], env=environment).stdout.decode().strip()
    return destination, commit


def configuration(config_file):
    config = json.loads(config_file.read_text(encoding='utf-8'))
    if config.get('schema_version') != 1:
        raise ValueError('Unsupported private evaluation configuration.')
    for key in ('builder_image', 'runtime_image', 'scanner_image', 'controller_image'):
        if not SHA.fullmatch(str(config.get(key, ''))):
            raise ValueError('Evaluation images must use actual provisioned immutable image IDs: ' + key)
    vulnerable = config.get('vulnerable_runtime_image')
    if vulnerable and not SHA.fullmatch(vulnerable):
        raise ValueError('The vulnerable runtime must use a provisioned immutable image ID.')
    root = PurePosixPath(config['work_root'])
    if not root.is_absolute() or root == PurePosixPath('/') or str(root).startswith(('/evaluation/', '/raw/', '/app/')):
        raise ValueError('Evaluation state must be a dedicated absolute directory outside code.')
    return config


@contextmanager
def configured_environment(config, runtime_image):
    values = {
        'SECURESPHERE_BUILD_ENABLED': 'true', 'SECURESPHERE_SIGNING_ENABLED': 'true',
        'SECURESPHERE_CONTAINER_ENABLED': 'true', 'SECURESPHERE_POLICY_ENABLED': 'true',
        'SECURESPHERE_BUILD_IMAGE': config['builder_image'],
        'SECURESPHERE_BUILD_COMMAND': json.dumps(PROFILE),
        'SECURESPHERE_ARTIFACT_ROOT': str(Path(config['work_root']) / 'artifacts'),
        'SECURESPHERE_SIGNING_KEY': config.get('private_key', config.get('signing_key', '')),
        'SECURESPHERE_SIGNING_PUBLIC_KEY': config.get('public_key', config.get('signing_public_key', '')),
        'SECURESPHERE_RUNTIME_BASE': runtime_image,
        'SECURESPHERE_TRIVY_IMAGE': config['scanner_image'],
        'SECURESPHERE_TRIVY_CACHE': config['trivy_cache'],
        'SECURESPHERE_IMAGE_OUTPUT_ROOT': str(Path(config['work_root']) / 'images'),
        'SECURESPHERE_CONTAINER_COMMAND': json.dumps(['python', '-m', 'evaluation_fixture']),
        'SECURESPHERE_CONTAINER_MIN_SEVERITY': 'HIGH',
        'SECURESPHERE_COSIGN': 'cosign', 'SECURESPHERE_OPA': 'opa',
    }
    keys = set(values) | {'SECURESPHERE_SBOM_SITE_PACKAGES', 'SECURESPHERE_RUNNER_URL'}
    old = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            if key in values:
                os.environ[key] = values[key]
            else:
                os.environ.pop(key, None)
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class StageObserver:
    """Time real calls. No returned verification result is invented or edited."""
    def __init__(self, recorder, config, case):
        self.recorder, self.config, self.case = recorder, config, case
        self.timings, self.observations, self.originals = [], [], {}
        self.process_modules = []
        self.failure = None

    def __enter__(self):
        from app.services import pipeline_service as pipeline
        from app.services import (source_verifier, dependency_verifier, sbom_verifier,
                                  signing_verifier, policy_service, container_verifier)
        self.module = pipeline
        for module in (source_verifier, dependency_verifier, sbom_verifier, signing_verifier, policy_service, container_verifier):
            original = module.subprocess
            self.process_modules.append((module, original))
            module.subprocess = RecordedSubprocess(original, self.recorder, module.__name__)
        self.container_module = container_verifier
        self.original_capture = container_verifier._capture_stream
        def capture(command, output, timeout, limit):
            index = len(self.recorder.commands)
            started = time.perf_counter()
            entry = {'argv': list(map(str, command)), 'observer': 'app.services.container_verifier._capture_stream',
                     'started_at': utcnow()}
            try:
                code = self.original_capture(command, output, timeout, limit)
                entry['returncode'] = code
                if output.is_file():
                    entry['output_bytes'] = output.stat().st_size
                    if output.suffix == '.json':
                        target = self.recorder.root / f'command-{index:03}-raw-{output.name}'
                        target.write_text(safe_text(output.read_text(encoding='utf-8')), encoding='utf-8')
                        entry['output_file'] = target.name
                return code
            finally:
                entry['duration_seconds'] = time.perf_counter()-started
                self.recorder.commands.append(entry)
                write_json(self.recorder.root / 'commands.json', self.recorder.commands)
        container_verifier._capture_stream = capture
        mapping = {'_validate_pipeline_inputs': 'input_validation', 'verify_source_repository': 'source',
                   'verify_dependency_lockfile': 'dependency', 'verify_dependency_sbom': 'sbom',
                   'verify_secure_build': 'build', 'sign_build_artifacts': 'signing',
                   'verify_container_release': 'container', 'evaluate_gate': 'policy'}
        for name, stage in mapping.items():
            original = getattr(pipeline, name)
            self.originals[name] = original
            setattr(pipeline, name, self._wrap(stage, original))
        return self

    def _wrap(self, stage, function):
        def observed(*args, **kwargs):
            started = time.perf_counter()
            entry = {'stage': stage, 'started_at': utcnow()}
            try:
                value = function(*args, **kwargs)
                signed = (isinstance(value, dict) and value.get('status') == 'pass'
                          and value.get('details', {}).get('signature_status') == 'verified'
                          and value.get('details', {}).get('attestation_status') == 'verified')
                if stage == 'signing' and self.case['kind'] == 'tampered_artifact' and signed:
                    from app.services.signing_verifier import verify_signed_build, get_signing_config
                    build = args[0]
                    release = Path(self.config['work_root']) / 'artifacts' / build['pipeline_run_id']
                    artifact = release / build['details']['artifacts'][0]['path']
                    before = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    with artifact.open('ab') as output:
                        output.write(b'\nSECURESPHERE_CONTROLLED_POST_SIGNING_MUTATION\n')
                    after = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    entry['controlled_mutation'] = {'point': 'after real signing, before real verification',
                                                    'before_sha256': before, 'after_sha256': after}
                    value = verify_signed_build(release, config=get_signing_config().trust,
                        expected_run_id=build['pipeline_run_id'], expected_commit=build['details']['commit_hash'])
                entry['result'] = value
                if stage == 'container' and isinstance(value, dict):
                    directory = value.get('details', {}).get('image_directory')
                    if directory:
                        report = Path(self.config['work_root']) / 'images' / directory / 'trivy-report.json'
                        if report.is_file():
                            (self.recorder.root / 'raw-trivy-report.json').write_bytes(report.read_bytes())
                return value
            except Exception as exc:
                chain, current = [], exc
                while current is not None and len(chain) < 6:
                    chain.append({'type': type(current).__name__, 'message': safe_text(current)})
                    current = current.__cause__
                entry['error_chain'] = chain
                self.failure = {'stage': stage, 'error_chain': chain}
                raise
            finally:
                entry['duration_seconds'] = time.perf_counter()-started
                self.timings.append({'stage': stage, 'duration_seconds': entry['duration_seconds']})
                self.observations.append(entry)
                write_json(self.recorder.root / 'real-stage-observations.json', self.observations)
        return observed

    def __exit__(self, *unused):
        for name, original in self.originals.items():
            setattr(self.module, name, original)
        for module, original in self.process_modules:
            module.subprocess = original
        self.container_module._capture_stream = self.original_capture


class RecordedSubprocess:
    """Observe real verifier subprocesses before their temporary reports disappear.

    Only stdout/stderr routing changes for commands whose production code sends
    them to DEVNULL. Arguments, return codes, tool bytes and policy inputs are
    unchanged. Private environment values and key files are never serialized.
    """
    def __init__(self, original, recorder, label):
        self.original, self.recorder, self.label = original, recorder, label

    def __getattr__(self, name):
        return getattr(self.original, name)

    def run(self, arguments, **kwargs):
        index = len(self.recorder.commands)
        entry = {'argv': list(map(str, arguments)), 'observer': self.label, 'started_at': utcnow()}
        started = time.perf_counter()
        observed_kwargs = dict(kwargs)
        for stream in ('stdout', 'stderr'):
            if observed_kwargs.get(stream) == self.original.DEVNULL:
                observed_kwargs[stream] = self.original.PIPE
        try:
            result = self.original.run(arguments, **observed_kwargs)
            entry['returncode'] = result.returncode
            for stream in ('stdout', 'stderr'):
                content = getattr(result, stream, None)
                if content is not None:
                    if isinstance(content, bytes):
                        content = content.decode('utf-8', errors='replace')
                    target = self.recorder.root / f'command-{index:03}-{stream}.txt'
                    target.write_text(safe_text(content), encoding='utf-8')
                    entry[stream + '_file'] = target.name
            if self.label.endswith('policy_service') and kwargs.get('input') is not None:
                value = kwargs['input']
                if isinstance(value, bytes):value = value.decode('utf-8', errors='replace')
                target = self.recorder.root / f'command-{index:03}-policy-input.json'
                target.write_text(safe_text(value), encoding='utf-8')
                entry['input_file'] = target.name
            arguments = list(map(str, arguments))
            if self.label.endswith('policy_service'):
                for flag, suffix in (('--input', 'policy-input.json'), ('--data', 'platform-policy.rego')):
                    if flag in arguments:
                        source = Path(arguments[arguments.index(flag)+1])
                        if source.is_file():
                            target = self.recorder.root / f'command-{index:03}-{suffix}'
                            target.write_text(safe_text(source.read_text(encoding='utf-8')), encoding='utf-8')
                            entry[flag[2:] + '_file'] = target.name
            files = []
            if '--report-path' in arguments and '--redact' in arguments:
                files.append(('gitleaks', Path(arguments[arguments.index('--report-path')+1])))
            for argument in arguments:
                if argument.startswith(('cyclonedx-json=', 'spdx-json=')):
                    files.append((argument.partition('=')[0], Path(argument.partition('=')[2])))
            entry['reports'] = []
            for label, source in files:
                if source.is_file():
                    target = self.recorder.root / f'command-{index:03}-raw-{label}.json'
                    target.write_text(safe_text(source.read_text(encoding='utf-8')), encoding='utf-8')
                    entry['reports'].append(target.name)
            return result
        except Exception as exc:
            entry['error_type'] = type(exc).__name__
            raise
        finally:
            entry['duration_seconds'] = time.perf_counter()-started
            self.recorder.commands.append(entry)
            write_json(self.recorder.root / 'commands.json', self.recorder.commands)


def classify_secure(case, result, admission=None, failure=None):
    """Distinguish actual seeded-problem detection from infrastructure failure."""
    kind = case['kind']
    evidence = {item['stage']: item for item in (result or {}).get('evidence', [])}
    native = []
    for decision in (result or {}).get('policy_evaluations', []):
        native.extend(decision.get('reasons', []))
    if admission:
        native.extend(admission['policy_evaluation'].get('reasons', []))
    decision = (admission or result or {}).get('policy_decision', 'not_reached')
    stage, detected = '', False
    if kind == 'committed_secret' and evidence.get('source', {}).get('status') == 'fail':
        source = evidence['source']
        if source.get('details', {}).get('secret_scan', {}).get('findings_count', 0) > 0:
            stage, detected = 'source', True
    elif kind == 'vulnerable_dependency' and evidence.get('dependency', {}).get('status') == 'fail':
        if evidence['dependency'].get('findings_count', 0) > 0:
            stage, detected = 'dependency', True
    elif kind == 'unpinned_requirements' and failure and failure['stage'] == 'input_validation':
        causes = failure.get('error_chain', [])
        if any(error['type'] == 'SBOMVerificationError' and 'unsupported entry' in error['message'] for error in causes):
            stage, detected, decision = 'input_validation', True, 'input_rejected'
            native.extend(error['type'] for error in causes)
    elif kind == 'tampered_artifact' and evidence.get('signing', {}).get('status') == 'fail':
        reason = evidence['signing'].get('details', {}).get('rejection_reason')
        if reason in {'artifact_digest_mismatch', 'artifact_size_mismatch'}:
            stage, detected = 'signing', True
            native.append(reason)
    elif kind == 'vulnerable_image' and evidence.get('container', {}).get('status') == 'fail':
        counts = evidence['container'].get('details', {}).get('severity_counts', {})
        if counts.get('HIGH', 0) + counts.get('CRITICAL', 0) > 0:
            stage, detected = 'container', True
    elif kind == 'digest_mismatch' and admission:
        if 'image_digest_not_approved' in admission['policy_evaluation'].get('reasons', []):
            stage, detected = 'deployment', True
    elif kind == 'clean':
        # Do not hide an unexpected control finding as infrastructure failure.
        # These require review: they can be a scanner false positive, fixture
        # drift/new advisory, or an unplanned integrity problem.
        for candidate in ('source', 'dependency', 'sbom', 'signing', 'container'):
            item = evidence.get(candidate, {})
            details = item.get('details', {})
            if details.get('execution_status') == 'blocked' or item.get('status') != 'fail':
                continue
            completed_finding = {
                'source': details.get('secret_scan', {}).get('findings_count', 0) > 0,
                'dependency': item.get('findings_count', 0) > 0 and bool(details.get('findings')),
                'sbom': details.get('validation', {}).get('findings_count', 0) > 0,
                'signing': bool(details.get('rejection_reason')),
                'container': details.get('blocking_findings', 0) > 0 and bool(details.get('severity_counts')),
            }[candidate]
            if completed_finding:
                stage, detected = candidate, True
                reason = item.get('details', {}).get('rejection_reason')
                if reason:native.append(reason)
                break
        if not detected and admission and admission.get('policy_decision') == 'deny' and not failure:
            # A real returned admission denial is observable, unlike a DB/tool
            # exception. It is a control false-block candidate requiring review,
            # not automatically a confirmed policy/scanner false positive.
            stage, detected = 'deployment', True
    if detected:
        return {'outcome': 'unexpected_security_signal' if kind == 'clean' else 'security_detected', 'detected': True, 'caught_stage': stage,
                'gate_decision': decision, 'reason_codes': sorted(set(native))}
    admission_allowed = (admission and admission.get('policy_decision') == 'allow'
                         and admission.get('evidence', {}).get('stage') == 'deployment'
                         and admission.get('evidence', {}).get('status') == 'pass')
    if result and result.get('status') == 'completed' and decision == 'allow' and admission_allowed and not failure:
        return {'outcome': 'completed', 'detected': False, 'caught_stage': '',
                'gate_decision': decision, 'reason_codes': sorted(set(native))}
    if result and result.get('status') == 'completed' and admission is None:
        decision = 'not_reached'
    return {'outcome': 'operational_error', 'detected': None, 'caught_stage': (failure or {}).get('stage', ''),
            'gate_decision': decision, 'reason_codes': sorted(set(native))}


def secure_trial(config, case, source, recorder):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.services import pipeline_service
    from app.services.deployment_verifier import DeploymentConfig, verify_deployment
    from app.services.policy_service import get_policy_config
    runtime = config.get('vulnerable_runtime_image') if case['kind'] == 'vulnerable_image' else config['runtime_image']
    if not runtime:
        return {'outcome': 'not_run', 'detected': None, 'caught_stage': '', 'gate_decision': 'not_reached',
                'reason_codes': [], 'not_run_reason': 'The intentionally vulnerable runtime image was not provisioned.',
                'total_seconds': None, 'stage_timings': []}
    result = admission = external_failure = None
    phase = 'verification'
    engine = create_engine(os.environ['SECURESPHERE_DATABASE_URL'])
    started = time.perf_counter()
    with configured_environment(config, runtime), StageObserver(recorder, config, case) as observer:
        try:
            with Session(engine) as session:
                result = pipeline_service.run_verification_pipeline(session, source_repo=source,
                    dependency_lockfile=source / case.get('lockfile', 'requirements.txt'),
                    scanner_path='osv-scanner', syft_path='syft', actor='securesphere-evaluation')
            write_json(recorder.root / 'pipeline-result.json', result)
            if result['status'] == 'completed' and result['policy_decision'] == 'allow':
                phase = 'deployment'
                container = next(item for item in result['evidence'] if item['stage'] == 'container')
                digest = container['details']['image_manifest_digest']
                if not digest:
                    raise RuntimeError('The exported image did not contain a single-platform manifest digest.')
                requested = digest
                if case['kind'] == 'digest_mismatch':
                    requested = 'sha256:' + ('0' if digest[7] != '0' else '1') + digest[8:]
                image = 'localhost:15010/securesphere/evaluation@' + requested
                checkpoint = time.perf_counter()
                try:
                    with Session(engine) as session:
                        admission = verify_deployment(session, run_id=result['pipeline_run_id'], image=image,
                            namespace='securesphere-evaluation', config=DeploymentConfig(('securesphere-evaluation',)),
                            policy=get_policy_config(), actor='securesphere-evaluation', dry_run=False,
                            request_details={'evaluation': True, 'method': 'policy_preflight',
                                             'controlled_digest_mutation': case['kind'] == 'digest_mismatch'})
                finally:
                    observer.timings.append({'stage': 'deployment', 'duration_seconds': time.perf_counter()-checkpoint})
                write_json(recorder.root / 'admission-result.json', admission)
        except Exception as exc:
            external_failure = observer.failure or {'stage': phase if phase == 'deployment' else 'orchestration',
                'error_chain': [{'type': type(exc).__name__, 'message': safe_text(exc)}]}
            write_json(recorder.root / 'trial-exception.json', {'type': type(exc).__name__, 'message': safe_text(exc),
                                                              'observed_failure': external_failure})
        finally:
            engine.dispose()
        classification = classify_secure(case, result, admission, external_failure or observer.failure)
        return {**classification, 'total_seconds': time.perf_counter()-started,
                'run_id': (result or {}).get('pipeline_run_id', ''), 'stage_timings': observer.timings,
                'scope': 'real six-stage verification and database-backed admission policy; no Kubernetes request or runtime event'}


def baseline_trial(config, case, source, work, recorder):
    started = time.perf_counter()
    timings = []
    trial_result = None
    runtime = config.get('vulnerable_runtime_image') if case['kind'] == 'vulnerable_image' else config['runtime_image']
    if not runtime:
        return {'outcome': 'not_run', 'detected': None, 'caught_stage': '', 'gate_decision': 'not_configured',
                'reason_codes': [], 'not_run_reason': 'The intentionally vulnerable runtime image was not provisioned.',
                'total_seconds': None, 'stage_timings': []}
    name = 'securesphere-evaluation-baseline-' + uuid.uuid4().hex
    base_tag, image_tag = name + ':base', name + ':image'
    created_tags = []
    try:
        checkpoint = time.perf_counter()
        checkout = work / 'checkout'
        recorder.command(['git', 'clone', '--local', '--no-hardlinks', str(source), str(checkout)], timeout=30)
        timings.append({'stage': 'checkout', 'duration_seconds': time.perf_counter()-checkpoint})
        arguments = ['docker', 'run', '--name', name, '--pull=never', '--network=none',
            '--label', 'securesphere.evaluation=true', '--label', 'securesphere.evaluation.owner=securesphere-evaluation',
            '--read-only', '--user', '10001:10001', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
            '--pids-limit=128', '--memory=512m', '--memory-swap=512m', '--cpus=1', '--log-driver=none',
            '--tmpfs', '/work:rw,nosuid,nodev,size=256m,mode=1777',
            '--tmpfs', '/out:rw,noexec,nosuid,nodev,size=128m,mode=1777',
            '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777',
            '--mount', f'type=bind,source={checkout},target=/src,readonly',
            '--env', 'HOME=/tmp', '--env', 'PYTHONDONTWRITEBYTECODE=1', '--entrypoint', 'python',
            config['builder_image'], '-I', '-c', BASELINE_SCRIPT]
        checkpoint = time.perf_counter()
        output = recorder.command(arguments, timeout=360, binary=True)
        timings.append({'stage': 'build_profile', 'duration_seconds': time.perf_counter()-checkpoint})
        unpacked = work / 'output'; unpacked.mkdir()
        with tarfile.open(fileobj=io.BytesIO(output.stdout), mode='r:') as archive:
            archive.extractall(unpacked, filter='data')
        profile = json.loads((unpacked / 'meta/profile-status.json').read_text())
        log = (unpacked / 'meta/profile.log').read_text(encoding='utf-8', errors='replace')
        (recorder.root / 'plain-profile.log').write_text(safe_text(log), encoding='utf-8')
        for line in log.splitlines():
            if line.startswith('SECURESPHERE_EVALUATION_TIMINGS='):
                details = json.loads(line.partition('=')[2])
                write_json(recorder.root / 'plain-profile-timings.json', details)
                for stage, value in details.items():
                    timings.append({'stage': 'profile_detail:' + stage, 'duration_seconds': value['duration_seconds']})
        if profile['returncode']:
            raise RuntimeError('The conventional install/test/build workload failed; this is not counted as a security detection.')
        wheels = list((unpacked / 'artifacts').glob('*.whl'))
        if len(wheels) != 1:
            raise RuntimeError('The conventional build did not produce exactly one wheel.')
        wheel = wheels[0]
        if case['kind'] == 'tampered_artifact':
            with wheel.open('ab') as stream:
                stream.write(b'\nSECURESPHERE_CONTROLLED_POST_BUILD_MUTATION\n')
            write_json(recorder.root / 'controlled-mutation.json', {'point': 'after unsigned conventional build',
                'verification': 'none configured', 'sha256_after': hashlib.sha256(wheel.read_bytes()).hexdigest()})
        context = work / 'image-context'; context.mkdir()
        with zipfile.ZipFile(wheel) as archive:
            archive.extractall(context / 'python')
        shutil.copyfile(wheel, context / 'package.whl')
        recorder.command(['docker', 'image', 'tag', runtime, base_tag]); created_tags.append(base_tag)
        (context / 'Dockerfile').write_text(
            f'FROM {base_tag}\nCOPY python/ /opt/securesphere/python/\n'
            'COPY package.whl /opt/securesphere/release/package.whl\n'
            'ENV PYTHONPATH=/opt/securesphere/python PYTHONDONTWRITEBYTECODE=1\n'
            'WORKDIR /opt/securesphere/python\nUSER 10001:10001\n'
            'ENTRYPOINT ["python","-m","evaluation_fixture"]\nCMD []\n', encoding='utf-8')
        checkpoint = time.perf_counter()
        recorder.command(['docker', 'build', '--pull=false', '--network=none', '--no-cache', '--provenance=false',
                          '--quiet', '--tag', image_tag, str(context)], timeout=300)
        created_tags.append(image_tag)
        timings.append({'stage': 'container_build', 'duration_seconds': time.perf_counter()-checkpoint})
        trial_result = {'outcome': 'completed', 'detected': False, 'caught_stage': '', 'gate_decision': 'not_configured',
                'reason_codes': [], 'total_seconds': time.perf_counter()-started, 'stage_timings': timings,
                'scope': 'checkout/install/test/build/image assembly only; no security or admission verifier configured'}
        return trial_result
    except Exception as exc:
        write_json(recorder.root / 'trial-exception.json', {'type': type(exc).__name__, 'message': safe_text(exc)})
        trial_result = {'outcome': 'operational_error', 'detected': None, 'caught_stage': '',
                'gate_decision': 'not_configured', 'reason_codes': [], 'total_seconds': time.perf_counter()-started,
                'stage_timings': timings}
        return trial_result
    finally:
        checkpoint = time.perf_counter()
        cleanup_errors = []
        for arguments in ([['docker', 'rm', '--force', name]] +
                          [['docker', 'image', 'rm', tag] for tag in reversed(created_tags)]):
            try:
                completed = recorder.command(arguments, timeout=30, check=False)
                if completed.returncode:
                    cleanup_errors.append({'argv': arguments, 'returncode': completed.returncode})
            except Exception as exc:
                cleanup_errors.append({'argv': arguments, 'error_type': type(exc).__name__})
        timings.append({'stage': 'cleanup', 'duration_seconds': time.perf_counter()-checkpoint})
        if trial_result is not None:
            # A returned dict is still updated before the finally block exits.
            # Both methods therefore include their actual cleanup wall time.
            trial_result['total_seconds'] = time.perf_counter()-started
            if cleanup_errors:
                write_json(recorder.root / 'cleanup-errors.json', cleanup_errors)
                trial_result.update(outcome='operational_error', detected=None,
                                    not_run_reason='Conventional pipeline resource cleanup did not complete.')


def metric(values):
    return {'n': len(values), 'mean': statistics.mean(values), 'min': min(values), 'max': max(values),
            'stddev': statistics.stdev(values) if len(values) > 1 else None} if values else None


def deviation_text(value):
    return f'{value:.6f}' if value is not None else 'N/A (n < 2)'


def detection_reasons(record):
    """Present first-boundary codes while preserving the full native union in CSV."""
    reasons = record.get('reason_codes', [])
    selected = {
        'committed_secret': {'failed_stage:source'},
        'vulnerable_dependency': {'failed_stage:dependency'},
        'unpinned_requirements': {'PipelineExecutionError', 'SBOMVerificationError'},
        'tampered_artifact': {'artifact_size_mismatch', 'artifact_digest_mismatch', 'failed_stage:signing'},
        'vulnerable_image': {'container_severity:HIGH', 'container_severity:CRITICAL'},
        'digest_mismatch': {'image_digest_not_approved'},
    }.get(record['kind'])
    return [reason for reason in reasons if selected is None or reason in selected]


def aggregate(records, output, *, smoke=False):
    """Summarize observed records only; unavailable/infrastructure rows stay null."""
    rows, stages = [], []
    for record in records:
        row = {field: record.get(field, '') for field in CSV_FIELDS}
        row['detected'] = '' if record.get('detected') is None else str(record['detected']).lower()
        row['reason_codes'] = ';'.join(record.get('reason_codes', []))
        rows.append(row)
        for stage in record.get('stage_timings', []):
            stages.append({**{key: record.get(key, '') for key in STAGE_FIELDS},
                           'stage': stage['stage'], 'duration_seconds': stage['duration_seconds']})
    for filename, fields, data in [('results.csv', CSV_FIELDS, rows), ('stage_timings.csv', STAGE_FIELDS, stages)]:
        with (output / filename).open('w', newline='', encoding='utf-8') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader(); writer.writerows(data)
    lines = ['# SecureSphere conventional-CI comparison', '',
             '**SMOKE RUN: not a five-repeat evaluation.**' if smoke else 'Results below are calculated only from the saved actual trial records.', '',
             '## Detection observations', '',
             '| Scenario | Plain pipeline detected / assessable | SecureSphere detected / assessable | SecureSphere boundary and actual reasons | Not assessable |',
             '| --- | --- | --- | --- | --- |']
    grouped = defaultdict(list)
    for record in records:
        grouped[record['scenario']].append(record)
    for scenario, items in grouped.items():
        cells = []
        for method in ('baseline', 'securesphere'):
            assessable = [item for item in items if item['method'] == method and item.get('detected') is not None]
            cells.append(f"{sum(item['detected'] is True for item in assessable)} / {len(assessable)}")
        boundaries = sorted({item.get('caught_stage', '') for item in items if item['method'] == 'securesphere' and item.get('caught_stage')})
        reasons = sorted({reason for item in items if item['method'] == 'securesphere' for reason in detection_reasons(item)})
        missing = sum(item.get('detected') is None for item in items)
        lines.append('| ' + ' | '.join([scenario, *cells, '; '.join(boundaries + reasons) or 'No seeded security issue reported', str(missing)]) + ' |')
    lines += ['', 'A detector count is not a count of CVEs. `Not assessable` includes operational errors and explicitly unrun scenarios; those observations are never counted as either successful detection or a clean result.',
              'The detection table selects recorded first-boundary/seed reason codes. The complete native reason union remains in CSV and raw records; downstream blocked-stage reasons are not additional detections.', '',
              '## Latency', '', '| Scenario | Method | n | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |', '| --- | --- | ---: | ---: | ---: | ---: | ---: |']
    summary = {'scenario_latency': [], 'stage_latency': [], 'paired_clean_overhead': None}
    for scenario, items in grouped.items():
        for method in ('baseline', 'securesphere'):
            values = [item['total_seconds'] for item in items if item['method'] == method and item.get('detected') is not None and item.get('total_seconds') is not None]
            result = metric(values)
            if result:
                summary['scenario_latency'].append({'scenario': scenario, 'method': method, **result})
                lines.append(f"| {scenario} | {method} | {result['n']} | {result['mean']:.6f} | {result['min']:.6f} | {result['max']:.6f} | {deviation_text(result['stddev'])} |")
            else:
                lines.append(f'| {scenario} | {method} | 0 | not run / not assessable | - | - | - |')
    lines += ['', '### Per-stage observations', '', '| Method | Stage | n calls | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |', '| --- | --- | ---: | ---: | ---: | ---: | ---: |']
    by_stage = defaultdict(list)
    for record in records:
        if record.get('detected') is not None:
            for stage in record.get('stage_timings', []):
                by_stage[(record['method'], stage['stage'])].append(stage['duration_seconds'])
    for (method, stage), values in sorted(by_stage.items()):
        result = metric(values); summary['stage_latency'].append({'method': method, 'stage': stage, **result})
        lines.append(f"| {method} | {stage} | {result['n']} | {result['mean']:.6f} | {result['min']:.6f} | {result['max']:.6f} | {deviation_text(result['stddev'])} |")
    pairs = defaultdict(dict)
    for record in records:
        if record['kind'] == 'clean' and record['outcome'] == 'completed':
            pairs[record['replicate']][record['method']] = record['total_seconds']
    differences = [pair['securesphere']-pair['baseline'] for pair in pairs.values() if set(pair) == {'baseline', 'securesphere'}]
    if differences:
        result = metric(differences); summary['paired_clean_overhead'] = result
        lines += ['', f"Paired clean-control overhead (SecureSphere total minus plain pipeline total): n={result['n']}, mean={result['mean']:.6f} s, min={result['min']:.6f} s, max={result['max']:.6f} s, sample std dev={deviation_text(result['stddev'])} s."]
    else:
        lines += ['', 'Paired clean-control overhead was not calculated: no completed baseline/SecureSphere pair was available.']
    lines += ['', '## Limits of this evaluation', '',
              '- These are fixed, small, synthetic single-problem repositories and explicitly controlled artifact/base-image/request mutations, not a representative prevalence or precision/recall benchmark.',
              '- Both methods execute the same trusted offline install/test/build profile and final-image assembly from the declared runtime base. Provisioning/downloads are excluded; source checks and OSV still depend on the recorded tooling/advisory state and network. Method order alternates by replicate; scenario order and cache warmth can still affect latency.',
              '- The ordinary baseline has no security/admission verifier. A failed command is operational failure, not successful vulnerability detection; an absent security gate is not a claim that Kubernetes admitted an image.',
              '- SecureSphere runs real verifiers and normal OPA gates. Timing wrappers call those functions without fabricating responses. The tamper case signs real bytes, changes the wheel, then calls the real signature verifier again before the normal signing gate. A native artifact-size mismatch rejects before another cryptographic CLI verification of the changed bytes.',
              '- Unpinned requirements are rejected by native input validation before OPA; the recorded decision is input_rejected and the exception type is preserved, rather than inventing an OPA reason.',
              '- Deployment observations use the real database-backed admission policy function, not a Kubernetes webhook request or Pod deployment. No runtime event is triggered by these scenarios; asynchronous runtime coverage/latency is outside this comparison.',
              '- Source signatures remain optional in this configuration; unsigned-source and lockfile-only SBOM warnings are recorded honestly and do not count as a detected seeded problem.',
              '- The control has no intentionally seeded problem. Any genuine scanner/integrity finding is retained as an unexpected control signal (a false-positive candidate), not hidden as an operational error. New advisories or fixture drift require review before calling it a confirmed false positive.',
              '- Per-stage rows are actual calls: input validation and OPA can run multiple times, and failed pipelines short-circuit. Profile detail rows are nested inside baseline build_profile and must not be double-counted.',
              '- Timings include container startup, archive/image transport and raw-output instrumentation. Baseline checkout and SecureSphere immutable-source archiving are implemented differently; the paired total is measured end-to-end prototype overhead, not an isolated scanner microbenchmark.',
              '- Each row links its raw record. Missing capabilities are marked not_run and need the exact reproduction command below, not a substituted successful fixture.', '',
              '## Reproduce', '', 'From the project root after provisioning the dedicated evaluation state:', '',
              '```text', 'python evaluation/provision.py', 'python evaluation/run_experiments.py --runs 5',
              'python evaluation/plot_results.py', '```', '']
    controls = [record for record in records if record['kind'] == 'clean' and record['method'] == 'securesphere' and record.get('detected') is not None]
    lines += ['## No-seeded-problem control observations', '',
              f"SecureSphere reported {sum(record['detected'] is True for record in controls)} unexpected security signal(s) across {len(controls)} assessable control trial(s). This is a repeated controlled input, not a population false-positive rate or an automatically confirmed false-positive count.", '']
    unavailable = [record for record in records if record.get('detected') is None]
    if unavailable:
        lines += ['## Not run or not assessable in this environment', '']
        for record in unavailable:
            lines.append('- ' + record['scenario'] + ' / ' + record['method'] + ' / replicate ' + str(record['replicate'])
                         + ': ' + record.get('not_run_reason', 'An actual command or verifier could not complete; inspect the linked raw record.')
                         + ' Raw: `' + record['raw_record'] + '`.')
        lines += ['', 'Run the exact reproduction commands above on the demo laptop. Do not substitute synthetic successful outputs.', '']
    (output / 'results.md').write_text('\n'.join(lines), encoding='utf-8')
    write_json(output / 'summary.json', summary)
    return summary


def worker(args):
    config = configuration(args.config)
    if not os.environ.get('SECURESPHERE_DATABASE_URL'):
        raise ValueError('The dedicated disposable evaluation database must be configured privately.')
    database = urlsplit(os.environ['SECURESPHERE_DATABASE_URL'])
    if (config.get('network') != 'securesphere-evaluation'
            or config.get('database_container') != 'securesphere-evaluation-db'
            or database.hostname != 'securesphere-evaluation-db' or database.port != 5432
            or database.username != 'securesphere_app' or database.path != '/securesphere'):
        raise ValueError('Only the dedicated evaluation database and network may be used.')
    fixture_root, manifest = fixture_manifest()
    cases = [case for case in manifest['cases'] if not args.scenario or case['id'] in args.scenario]
    if not cases or (args.scenario and not set(args.scenario) <= {case['id'] for case in manifest['cases']}):
        raise ValueError('No requested fixture scenarios exist.')
    identifier = args.experiment_id or datetime.now(timezone.utc).strftime('experiment-%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8]
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,100}', identifier):
        raise ValueError('Invalid experiment identifier.')
    output = args.raw_root / identifier
    output.mkdir(parents=True, exist_ok=False)
    workspace = Path(config['work_root']) / 'experiments' / identifier
    workspace.mkdir(parents=True, exist_ok=False)
    materializer = Recorder(output / 'fixture-materialization')
    sources = {case['id']: materialize_fixture(fixture_root, manifest, case,
               workspace / 'fixtures' / case['id'], materializer) for case in cases}
    # Trust only the synthetic, specifically generated fixture paths. No broad
    # safe.directory wildcard and no target-controlled Git configuration.
    os.environ['GIT_CONFIG_COUNT'] = str(len(sources))
    for index, (source, unused) in enumerate(sources.values()):
        os.environ[f'GIT_CONFIG_KEY_{index}'] = 'safe.directory'
        os.environ[f'GIT_CONFIG_VALUE_{index}'] = str(source)
    write_json(output / 'experiment.json', {'experiment_id': identifier, 'started_at': utcnow(),
        'runs_per_scenario': args.runs, 'smoke': args.smoke, 'scenario_ids': [case['id'] for case in cases],
        'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'fixture_manifest_sha256': hashlib.sha256((fixture_root / 'manifest.json').read_bytes()).hexdigest(),
        'config_public': {key: config.get(key) for key in ('builder_image', 'runtime_image', 'vulnerable_runtime_image', 'scanner_image')},
        'scope': 'paired plain CI and real verification/admission-policy calls; not Kubernetes or runtime execution'})
    records = []
    for case in cases:
        source, commit = sources[case['id']]
        for replicate in range(1, args.runs+1):
            order = ('baseline', 'securesphere') if replicate % 2 else ('securesphere', 'baseline')
            for method in order:
                raw = output / case['id'] / str(replicate) / method
                recorder = Recorder(raw)
                work = workspace / case['id'] / str(replicate) / method; work.mkdir(parents=True)
                print(json.dumps({'experiment_id': identifier, 'scenario': case['id'], 'replicate': replicate,
                                  'method': method, 'status': 'running'}), flush=True)
                try:
                    result = baseline_trial(config, case, source, work, recorder) if method == 'baseline' else secure_trial(config, case, source, recorder)
                except Exception as exc:
                    write_json(raw / 'unavailable.json', {'error_type': type(exc).__name__, 'message': safe_text(exc)})
                    result = {'outcome': 'not_run', 'detected': None, 'caught_stage': '', 'gate_decision': 'not_reached',
                              'reason_codes': [], 'not_run_reason': safe_text(f'{type(exc).__name__}: {exc}'),
                              'total_seconds': None, 'stage_timings': []}
                record = {'experiment_id': identifier, 'scenario': case['id'], 'kind': case['kind'],
                          'replicate': replicate, 'method': method, 'commit': commit,
                          'raw_record': (raw / 'record.json').relative_to(args.raw_root).as_posix(),
                          'observed_at': utcnow(), **result}
                write_json(raw / 'record.json', record)
                records.append(record)
                aggregate(records, output, smoke=args.smoke)
                print(json.dumps({key: record.get(key) for key in ('scenario', 'replicate', 'method', 'outcome', 'detected', 'caught_stage', 'gate_decision', 'total_seconds')}), flush=True)
    write_json(output / 'records.json', records)
    write_json(args.raw_root / 'latest.json', {'experiment_id': identifier, 'smoke': args.smoke,
        'results_csv': identifier + '/results.csv', 'stage_timings_csv': identifier + '/stage_timings.csv',
        'results_md': identifier + '/results.md', 'summary_json': identifier + '/summary.json'})
    print(json.dumps({'experiment_id': identifier, 'records': len(records), 'finished_at': utcnow()}), flush=True)
    return 0


def host(args):
    project = CODE_ROOT.parent
    state = (args.state or project.parent / '.securesphere-evaluation').resolve()
    if state.is_relative_to(project) or state == project.parent:
        raise ValueError('Use a dedicated private evaluation state directory outside the checkout.')
    config_path = args.config or state / 'config.json'
    if not config_path.is_file():
        raise ValueError('Evaluation state is not provisioned. Run python evaluation/provision.py first.')
    config = configuration(config_path)
    identity_file = state / 'ownership.json'
    identity = json.loads(identity_file.read_text(encoding='utf-8')) if identity_file.is_file() else {}
    if (identity.get('owner') != 'securesphere-evaluation'
            or Path(identity.get('project', '')).resolve() != project.resolve()
            or config.get('network') != 'securesphere-evaluation'
            or config.get('database_container') != 'securesphere-evaluation-db'):
        raise ValueError('Evaluation state does not have the expected dedicated ownership.')
    environment_file = state / 'controller.env'
    if not environment_file.is_file() or environment_file.is_symlink():
        raise ValueError('The private evaluation controller.env file is missing or invalid.')
    user = config.get('controller_user', '10001:0')
    if not re.fullmatch(r'[0-9]+:[0-9]+', user):
        raise ValueError('Invalid configured evaluation controller user.')
    raw = project / 'docs/evaluation/raw'; raw.mkdir(parents=True, exist_ok=True)
    launcher_id = datetime.now(timezone.utc).strftime('launch-%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8]
    recorder = Recorder(raw / launcher_id)
    network = json.loads(recorder.command(['docker', 'network', 'inspect', '--format',
        '{"name":{{json .Name}},"labels":{{json .Labels}}}', 'securesphere-evaluation']).stdout)
    database = json.loads(recorder.command(['docker', 'inspect', '--type', 'container', '--format',
        '{"name":{{json .Name}},"labels":{{json .Config.Labels}},"running":{{json .State.Running}}}',
        'securesphere-evaluation-db']).stdout)
    for metadata in (network, database):
        labels = metadata.get('labels') or {}
        if labels.get('securesphere.evaluation') != 'true' or labels.get('securesphere.evaluation.owner') != 'securesphere-evaluation':
            raise ValueError('An evaluation Docker resource has foreign ownership; it will not be used.')
    if network.get('name') != 'securesphere-evaluation' or database.get('name') != '/securesphere-evaluation-db' or not database.get('running'):
        raise ValueError('The dedicated evaluation network/database is unavailable.')
    arguments = ['docker', 'run', '--rm', '--name', 'securesphere-evaluation-run-' + uuid.uuid4().hex,
        '--label', 'securesphere.evaluation=true', '--label', 'securesphere.evaluation.owner=securesphere-evaluation',
        '--pull=never', '--network', config.get('network', 'securesphere-evaluation'),
        '--user', user, '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
        '--memory=3g', '--cpus=2', '--pids-limit=256', '--env', 'PYTHONPATH=/app',
        '--env', 'HOME=/tmp', '--env', 'DOCKER_CONFIG=/tmp/docker-config', '--env', 'BUILDX_CONFIG=/tmp/buildx',
        '--tmpfs', '/tmp:rw,nosuid,size=256m,mode=1777', '--env-file', str(environment_file),
        '--mount', 'type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock',
        '--mount', f'type=bind,source={state},target={config["work_root"]}',
        '--mount', f'type=bind,source={CODE_ROOT},target=/evaluation,readonly',
        '--mount', f'type=bind,source={raw},target=/raw', '--entrypoint', 'python', config['controller_image'],
        '/evaluation/run_experiments.py', '--worker', '--config', str(PurePosixPath(config['work_root']) / config_path.name),
        '--raw-root', '/raw', '--runs', str(args.runs)]
    if args.smoke:
        arguments.append('--smoke')
    if args.experiment_id:
        arguments.extend(['--experiment-id', args.experiment_id])
    for scenario in args.scenario or []:
        arguments.extend(['--scenario', scenario])
    result = recorder.command(arguments, timeout=max(1800, args.runs*7*900), check=False)
    print(result.stdout.decode('utf-8', errors='replace'))
    if result.returncode:
        print('The evaluation worker did not finish; inspect saved raw launch output. No successful result was substituted.', file=sys.stderr)
        return result.returncode
    latest = json.loads((raw / 'latest.json').read_text(encoding='utf-8'))
    if args.no_publish:
        print('Observed diagnostic results remain in docs/evaluation/raw/' + latest['experiment_id'] + '; published comparison files were not changed.')
        return 0
    for key, name in [('results_csv', 'results.csv'), ('stage_timings_csv', 'stage_timings.csv'),
                      ('results_md', 'results.md'), ('summary_json', 'summary.json')]:
        shutil.copyfile(raw / latest[key], CODE_ROOT / (('smoke-' if args.smoke else '') + name))
    print('Observed results saved in evaluation/results.md and results.csv. Run python evaluation/plot_results.py to generate charts.')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--runs', type=int, default=5)
    parser.add_argument('--scenario', action='append')
    parser.add_argument('--experiment-id')
    parser.add_argument('--smoke', action='store_true', help='Allow a short diagnostic run; never labelled the final five-repeat evaluation.')
    parser.add_argument('--no-publish', action='store_true', help='Keep this separate cohort in its raw directory without replacing the published comparison.')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--raw-root', type=Path, default=Path('/raw'), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.runs < 1 or (args.runs < 5 and not args.smoke):
        parser.error('Use at least five repetitions, or explicitly select --smoke for an excluded diagnostic run.')
    if args.worker and args.config is None:
        parser.error('--worker requires its private configuration path.')
    try:
        return worker(args) if args.worker else host(args)
    except Exception as exc:
        print(safe_text(f'Evaluation could not complete: {type(exc).__name__}: {exc}'), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

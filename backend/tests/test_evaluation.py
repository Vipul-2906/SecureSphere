"""Evaluation accounting guards; these unit fixtures are never live scan results."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
from types import SimpleNamespace
import zipfile

import pytest


@pytest.fixture
def evaluation():
    path = Path(__file__).resolve().parents[2] / 'evaluation/run_experiments.py'
    spec = importlib.util.spec_from_file_location('securesphere_evaluation_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def result(evidence=(), *, status='failed', reasons=()):
    return {'status': status, 'policy_decision': 'allow' if status == 'completed' else 'deny',
            'evidence': list(evidence), 'policy_evaluations': [{'reasons': list(reasons)}]}


def test_clean_control_operational_denial_is_not_a_false_positive(evaluation):
    observed = evaluation.classify_secure({'kind': 'clean'}, result(reasons=['policy_engine_unavailable']))
    assert observed['outcome'] == 'operational_error' and observed['detected'] is None
    assert observed['reason_codes'] == ['policy_engine_unavailable']


def test_dependency_command_failure_is_not_seeded_vulnerability_detection(evaluation):
    observed = evaluation.classify_secure({'kind': 'vulnerable_dependency'},
        result(reasons=['stage_execution_error:dependency']))
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'


def test_real_shaped_dependency_finding_requires_failed_evidence_and_actual_count(evaluation):
    observed = evaluation.classify_secure({'kind': 'vulnerable_dependency'},
        result([{'stage': 'dependency', 'status': 'fail', 'findings_count': 2}], reasons=['failed_stage:dependency']))
    assert observed['detected'] is True and observed['caught_stage'] == 'dependency'


def test_unknown_image_severity_does_not_count_as_requested_high_critical_case(evaluation):
    observed = evaluation.classify_secure({'kind': 'vulnerable_image'}, result([
        {'stage': 'container', 'status': 'fail', 'details': {'severity_counts': {'UNKNOWN': 1, 'HIGH': 0, 'CRITICAL': 0}}}
    ], reasons=['unknown_vulnerability_severity']))
    assert observed['detected'] is None


def test_image_high_detection_preserves_native_opa_reason(evaluation):
    observed = evaluation.classify_secure({'kind': 'vulnerable_image'}, result([
        {'stage': 'container', 'status': 'fail', 'details': {'severity_counts': {'HIGH': 1}}}
    ], reasons=['container_severity:HIGH']))
    assert observed['detected'] is True and observed['reason_codes'] == ['container_severity:HIGH']


@pytest.mark.parametrize('rejection', ['artifact_digest_mismatch', 'artifact_size_mismatch'])
def test_tamper_detection_requires_native_artifact_integrity_rejection(evaluation, rejection):
    observed = evaluation.classify_secure({'kind': 'tampered_artifact'}, result([
        {'stage': 'signing', 'status': 'fail', 'details': {'rejection_reason': rejection}}
    ], reasons=['failed_stage:signing']))
    assert observed['detected'] is True and rejection in observed['reason_codes']


def test_unrelated_signature_failure_is_not_counted_as_the_seeded_artifact_tamper(evaluation):
    observed = evaluation.classify_secure({'kind': 'tampered_artifact'}, result([
        {'stage': 'signing', 'status': 'fail', 'details': {'rejection_reason': 'invalid_metadata'}}
    ], reasons=['failed_stage:signing']))
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'


def test_detection_table_does_not_present_downstream_placeholders_as_causal_detections(evaluation, tmp_path):
    record = {'experiment_id': 'unit-only', 'scenario': 'tampered_artifact', 'kind': 'tampered_artifact',
        'replicate': 1, 'method': 'securesphere', 'outcome': 'security_detected', 'detected': True,
        'caught_stage': 'signing', 'gate_decision': 'deny', 'total_seconds': 1.0, 'stage_timings': [],
        'reason_codes': ['artifact_size_mismatch', 'failed_stage:signing', 'failed_stage:container'],
        'raw_record': 'unit-only/record.json'}
    evaluation.aggregate([record], tmp_path)
    report = (tmp_path / 'results.md').read_text()
    assert 'artifact_size_mismatch' in report and 'failed_stage:signing' in report
    assert 'failed_stage:container' not in report
    assert 'failed_stage:container' in (tmp_path / 'results.csv').read_text()


def test_tamper_is_not_applied_when_real_signing_did_not_verify(evaluation, tmp_path):
    recorder = evaluation.Recorder(tmp_path / 'raw')
    artifact = tmp_path / 'artifacts' / 'run-unit-only' / 'unit.whl'
    artifact.parent.mkdir(parents=True);artifact.write_bytes(b'unchanged unit-only artifact')
    failure = {'stage': 'signing', 'status': 'fail',
               'details': {'signature_status': 'not_verified', 'rejection_reason': 'invalid_metadata'}}
    observer = evaluation.StageObserver(recorder, {'work_root': str(tmp_path)}, {'kind': 'tampered_artifact'})
    callback = observer._wrap('signing', lambda *a, **k: failure)
    returned = callback({'pipeline_run_id': 'run-unit-only', 'details': {'artifacts': [{'path': 'unit.whl'}]}})
    assert returned is failure and artifact.read_bytes() == b'unchanged unit-only artifact'
    assert 'controlled_mutation' not in observer.observations[0]


def test_unpinned_preflight_keeps_opa_not_reached_and_native_exception(evaluation):
    failure = {'stage': 'input_validation', 'error_chain': [
        {'type': 'PipelineExecutionError', 'message': 'Inputs invalid'},
        {'type': 'SBOMVerificationError', 'message': 'The dependency lockfile contains an unsupported entry at line 1.'}]}
    observed = evaluation.classify_secure({'kind': 'unpinned_requirements'}, None, failure=failure)
    assert observed['detected'] is True and observed['gate_decision'] == 'input_rejected'
    assert observed['caught_stage'] == 'input_validation'
    assert 'SBOMVerificationError' in observed['reason_codes']
    assert not any(reason.startswith('failed_stage:') for reason in observed['reason_codes'])


def test_completed_clean_control_is_not_a_security_finding(evaluation):
    admission = {'policy_decision': 'allow', 'policy_evaluation': {'reasons': []},
                 'evidence': {'stage': 'deployment', 'status': 'pass'}}
    observed = evaluation.classify_secure({'kind': 'clean'}, result(status='completed'), admission)
    assert observed['detected'] is False and observed['outcome'] == 'completed'


def test_completed_verifiers_without_admission_result_are_not_a_completed_trial(evaluation):
    observed = evaluation.classify_secure({'kind': 'clean'}, result(status='completed'))
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'
    assert observed['gate_decision'] == 'not_reached'


def test_native_admission_denial_on_clean_control_is_observed_false_block_candidate(evaluation):
    admission = {'policy_decision': 'deny', 'policy_evaluation': {'reasons': ['image_approval_expired']},
                 'evidence': {'stage': 'deployment', 'status': 'fail'}}
    observed = evaluation.classify_secure({'kind': 'clean'}, result(status='completed'), admission)
    assert observed['detected'] is True and observed['outcome'] == 'unexpected_security_signal'
    assert observed['caught_stage'] == 'deployment' and observed['gate_decision'] == 'deny'
    assert observed['reason_codes'] == ['image_approval_expired']


def test_admission_callback_exception_after_completed_pipeline_stays_operational(evaluation, monkeypatch, tmp_path):
    from app.services import pipeline_service, deployment_verifier
    import sqlalchemy
    import sqlalchemy.orm
    class Engine:
        def dispose(self):pass
    class Session:
        def __init__(self, engine):pass
        def __enter__(self):return self
        def __exit__(self, *args):pass
    monkeypatch.setattr(sqlalchemy, 'create_engine', lambda unused: Engine())
    monkeypatch.setattr(sqlalchemy.orm, 'Session', Session)
    pipeline = result([{'stage': 'container', 'status': 'pass',
                        'details': {'image_manifest_digest': 'sha256:' + 'a'*64}}], status='completed')
    pipeline['pipeline_run_id'] = 'run-' + 'a'*12
    monkeypatch.setattr(pipeline_service, 'run_verification_pipeline', lambda *a, **k: pipeline)
    callbacks = []
    def unavailable(*args, **kwargs):
        callbacks.append(kwargs['run_id'])
        raise RuntimeError('unit-only actual callback exception')
    monkeypatch.setattr(deployment_verifier, 'verify_deployment', unavailable)
    monkeypatch.setenv('SECURESPHERE_DATABASE_URL', 'postgresql+psycopg://unit:private-unit-db@unit.invalid/db')
    config = {'work_root': str(tmp_path / 'state'), 'trivy_cache': str(tmp_path / 'cache'),
              **{key: 'sha256:'+'a'*64 for key in ('builder_image', 'runtime_image', 'scanner_image')}}
    recorder = evaluation.Recorder(tmp_path / 'raw')
    observed = evaluation.secure_trial(config, {'kind': 'clean'}, tmp_path / 'source', recorder)
    assert callbacks == [pipeline['pipeline_run_id']]
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'
    assert observed['caught_stage'] == 'deployment' and observed['gate_decision'] == 'not_reached'
    assert any(item['stage'] == 'deployment' for item in observed['stage_timings'])
    failure = json.loads((recorder.root / 'trial-exception.json').read_text())
    assert failure['observed_failure']['stage'] == 'deployment'
    assert failure['observed_failure']['error_chain'][0]['type'] == 'RuntimeError'


def test_clean_control_genuine_scanner_finding_is_not_hidden_as_infrastructure_failure(evaluation):
    observed = evaluation.classify_secure({'kind': 'clean'}, result([
        {'stage': 'dependency', 'status': 'fail', 'findings_count': 1,
         'details': {'findings': [{'vulnerability_ids': ['unit-only-advisory']}]}}
    ], reasons=['failed_stage:dependency']))
    assert observed['detected'] is True and observed['caught_stage'] == 'dependency'
    assert observed['outcome'] == 'unexpected_security_signal'
    assert observed['reason_codes'] == ['failed_stage:dependency']


def test_clean_control_blocked_placeholders_after_tool_failure_remain_operational(evaluation):
    recorded = result([
        {'stage': 'signing', 'status': 'fail', 'findings_count': 1,
         'details': {'execution_status': 'blocked', 'signature_status': 'not_verified'}},
        {'stage': 'container', 'status': 'fail', 'findings_count': 1,
         'details': {'execution_status': 'blocked', 'artifact_binding_verified': False}},
    ], reasons=['stage_execution_error:source', 'failed_stage:container'])
    recorded['stage_errors'] = [{'stage': 'source', 'error_type': 'SourceVerificationError'}]
    observed = evaluation.classify_secure({'kind': 'clean'}, recorded)
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'


def test_clean_control_bare_failure_count_without_native_finding_is_not_detection(evaluation):
    observed = evaluation.classify_secure({'kind': 'clean'}, result([
        {'stage': 'dependency', 'status': 'fail', 'findings_count': 1, 'details': {}}
    ], reasons=['stage_execution_error:dependency']))
    assert observed['detected'] is None and observed['outcome'] == 'operational_error'


def test_one_observation_has_undefined_sample_standard_deviation(evaluation, tmp_path):
    assert evaluation.metric([1.0])['stddev'] is None
    records = [{'experiment_id': 'unit-only', 'scenario': 'clean', 'kind': 'clean',
        'replicate': 1, 'method': 'baseline', 'outcome': 'completed', 'detected': False,
        'total_seconds': 1.0, 'reason_codes': [], 'stage_timings': [], 'raw_record': 'unit-fixture'}]
    summary = evaluation.aggregate(records, tmp_path, smoke=True)
    assert summary['scenario_latency'][0]['stddev'] is None
    assert 'N/A (n < 2)' in (tmp_path / 'results.md').read_text()


def test_statistics_exclude_operational_failures_and_use_paired_clean_runs(evaluation, tmp_path):
    records = []
    for replicate, baseline, secure in [(1, 2.0, 5.0), (2, 4.0, 7.0)]:
        for method, seconds in [('baseline', baseline), ('securesphere', secure)]:
            records.append({'experiment_id': 'unit-only', 'scenario': 'clean', 'kind': 'clean',
                'replicate': replicate, 'method': method, 'outcome': 'completed', 'detected': False,
                'total_seconds': seconds, 'reason_codes': [], 'stage_timings': [], 'raw_record': 'unit-fixture'})
    records.append({'experiment_id': 'unit-only', 'scenario': 'clean', 'kind': 'clean',
        'replicate': 3, 'method': 'securesphere', 'outcome': 'operational_error', 'detected': None,
        'total_seconds': 0.01, 'reason_codes': [], 'stage_timings': [], 'raw_record': 'unit-error'})
    summary = evaluation.aggregate(records, tmp_path)
    assert summary['paired_clean_overhead']['n'] == 2
    assert summary['paired_clean_overhead']['mean'] == 3.0
    assert all(row['n'] == 2 for row in summary['scenario_latency'])
    text = (tmp_path / 'results.md').read_text()
    assert 'Not run or not assessable' in text and 'unit-error' in text


def test_raw_observer_preserves_actual_exit_code_and_report_before_cleanup(evaluation, tmp_path):
    report = tmp_path / 'redacted.json'
    report.write_text('[{"Secret":"REDACTED","RuleID":"unit-only"}]')
    seen = []
    class Native:
        DEVNULL = subprocess.DEVNULL
        PIPE = subprocess.PIPE
        @staticmethod
        def run(arguments, **kwargs):
            seen.append((arguments, kwargs))
            return subprocess.CompletedProcess(arguments, 2, b'native output', b'native diagnostic')
    recorder = evaluation.Recorder(tmp_path / 'raw')
    proxy = evaluation.RecordedSubprocess(Native, recorder, 'app.services.source_verifier')
    args = ['gitleaks', 'git', '--redact', '--report-path', str(report)]
    observed = proxy.run(args, capture_output=True)
    report.unlink()
    assert observed.returncode == 2 and seen[0][0] == args
    assert (recorder.root / recorder.commands[0]['reports'][0]).read_text().startswith('[{"Secret":"REDACTED"')


def test_private_environment_values_are_redacted_not_serialized(evaluation, monkeypatch, tmp_path):
    private = 'private-unit-password-not-an-experiment-result'
    monkeypatch.setenv('COSIGN_PASSWORD', private)
    evaluation.write_json(tmp_path / 'log.json', {'diagnostic': private})
    assert private not in (tmp_path / 'log.json').read_text()


def test_bare_database_password_in_native_error_is_redacted(evaluation, monkeypatch):
    password = 'private-database-password-unit-only'
    monkeypatch.setenv('SECURESPHERE_DATABASE_URL', 'postgresql+psycopg://test:' + password + '@unit.invalid/db')
    assert password not in evaluation.safe_text('Native diagnostic unexpectedly included ' + password)


def test_timed_out_command_preserves_partial_native_output_without_exit_code(evaluation, monkeypatch, tmp_path):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 1, output=b'unit partial stdout', stderr=b'unit partial stderr')
    monkeypatch.setattr(evaluation.subprocess, 'run', timeout)
    recorder = evaluation.Recorder(tmp_path / 'raw')
    with pytest.raises(subprocess.TimeoutExpired):recorder.command(['unit-only-command'], timeout=1)
    entry = recorder.commands[0]
    assert entry['error_type'] == 'TimeoutExpired' and entry['output_is_partial'] is True
    assert 'returncode' not in entry
    assert (recorder.root / entry['stdout_file']).read_text() == 'unit partial stdout'
    assert (recorder.root / entry['stderr_file']).read_text() == 'unit partial stderr'


def test_worker_configuration_accepts_daemon_posix_path_on_host(evaluation, tmp_path):
    config = {'schema_version': 1, 'work_root': '/run/desktop/mnt/host/d/private-evaluation',
              **{key: 'sha256:' + 'a'*64 for key in ('builder_image', 'runtime_image', 'scanner_image', 'controller_image')}}
    path = tmp_path / 'config.json'; path.write_text(json.dumps(config))
    assert evaluation.configuration(path)['work_root'] == config['work_root']


@pytest.mark.parametrize('root', ['/', 'relative/path', '/evaluation/nested', '/raw/reports'])
def test_state_cannot_be_root_or_inside_code_raw_mounts(evaluation, tmp_path, root):
    config = {'schema_version': 1, 'work_root': root,
              **{key: 'sha256:' + 'a'*64 for key in ('builder_image', 'runtime_image', 'scanner_image', 'controller_image')}}
    path = tmp_path / 'config.json'; path.write_text(json.dumps(config))
    with pytest.raises(ValueError):evaluation.configuration(path)


def test_short_run_requires_explicit_smoke_label(evaluation):
    with pytest.raises(SystemExit) as exc:evaluation.main(['--runs', '1'])
    assert exc.value.code == 2


def test_fixture_materialization_refuses_parent_template_tree(evaluation, tmp_path):
    fixture = tmp_path / 'templates'; fixture.mkdir()
    with pytest.raises(ValueError):
        evaluation.materialize_fixture(fixture, {'common': 'common'}, {'id': 'unit-only'},
                                       fixture / 'nested', evaluation.Recorder(tmp_path / 'raw'))


@pytest.mark.parametrize('cleanup_fails', [False, True])
def test_baseline_total_includes_cleanup_and_cleanup_failure_is_operational(evaluation, tmp_path, monkeypatch, cleanup_fails):
    wheel_bytes = io.BytesIO()
    with zipfile.ZipFile(wheel_bytes, 'w') as wheel:
        wheel.writestr('evaluation_fixture/__init__.py', 'VALUE = 1\n')
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as archive:
        for name, content in [('artifacts/unit-only.whl', wheel_bytes.getvalue()),
                              ('meta/profile-status.json', b'{"returncode":0}'),
                              ('meta/profile.log', b'unit test transport fixture; not an experiment')]:
            info = tarfile.TarInfo(name);info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    clock = [0.0]
    monkeypatch.setattr(evaluation, 'time', SimpleNamespace(perf_counter=lambda: clock[0]))
    recorder = evaluation.Recorder(tmp_path / 'raw')
    calls = []
    def command(arguments, **kwargs):
        calls.append(arguments)
        cleaning = arguments[:3] in (['docker', 'rm', '--force'], ['docker', 'image', 'rm'])
        clock[0] += 10.0 if cleaning else 1.0
        return subprocess.CompletedProcess(arguments, 1 if cleanup_fails and cleaning else 0,
                                            output.getvalue() if arguments[:2] == ['docker', 'run'] else b'', b'')
    monkeypatch.setattr(recorder, 'command', command)
    work = tmp_path / 'trial';work.mkdir()
    observed = evaluation.baseline_trial({'runtime_image': 'sha256:'+'a'*64, 'builder_image': 'sha256:'+'b'*64},
                                         {'kind': 'clean'}, tmp_path / 'source', work, recorder)
    cleanup = next(stage for stage in observed['stage_timings'] if stage['stage'] == 'cleanup')
    assert cleanup['duration_seconds'] == 30.0
    assert observed['total_seconds'] == 34.0
    assert observed['outcome'] == ('operational_error' if cleanup_fails else 'completed')
    assert observed['detected'] is (None if cleanup_fails else False)
    run = next(arguments for arguments in calls if arguments[:2] == ['docker', 'run'])
    assert '--rm' not in run
    assert len([arguments for arguments in calls if arguments[:3] == ['docker', 'rm', '--force']]) == 1


@pytest.fixture
def accounting():
    path = Path(__file__).resolve().parents[2] / 'evaluation/correct_artifact_accounting.py'
    spec = importlib.util.spec_from_file_location('securesphere_accounting_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def unit_accounting_cohort(tmp_path, *, rejection='artifact_size_mismatch'):
    """Explicit synthetic accounting inputs, never imported as measured results."""
    raw = tmp_path / 'raw';cohort = raw / 'unit-only-cohort'
    native_root = cohort / 'tampered_artifact/1/securesphere';native_root.mkdir(parents=True)
    record = {'experiment_id': 'unit-only-cohort', 'scenario': 'tampered_artifact', 'kind': 'tampered_artifact',
        'replicate': 1, 'method': 'securesphere', 'outcome': 'operational_error', 'detected': None,
        'caught_stage': '', 'gate_decision': 'deny', 'reason_codes': ['failed_stage:signing', 'failed_stage:container'],
        'total_seconds': 12.125, 'stage_timings': [{'stage': 'signing', 'duration_seconds': 2.375}],
        'commit': 'c'*40, 'run_id': 'unit-only-run',
        'raw_record': 'unit-only-cohort/tampered_artifact/1/securesphere/record.json'}
    native = {'stage': 'signing', 'status': 'fail', 'pipeline_run_id': 'unit-only-run',
              'details': {'rejection_reason': rejection}}
    observations = [{'stage': 'signing', 'controlled_mutation': {'before_sha256': 'a'*64, 'after_sha256': 'b'*64},
                     'result': native}]
    pipeline = {'pipeline_run_id': 'unit-only-run', 'status': 'failed', 'policy_decision': 'deny',
        'evidence': [{'stage': 'build', 'status': 'pass', 'details': {'artifacts': [{'sha256': 'a'*64}]}}, native],
        'policy_evaluations': [{'stage': 'signing', 'decision': 'deny', 'reasons': ['failed_stage:signing']}]}
    for name, value in [('record.json', record), ('real-stage-observations.json', observations), ('pipeline-result.json', pipeline)]:
        (native_root / name).write_text(json.dumps(value), encoding='utf-8')
    (cohort / 'records.json').write_text(json.dumps([record]), encoding='utf-8')
    return raw, cohort, record, native_root


@pytest.mark.parametrize('rejection', ['artifact_size_mismatch', 'artifact_digest_mismatch'])
def test_accounting_derivation_requires_native_rejection_and_preserves_every_measurement(accounting, tmp_path, rejection):
    raw, cohort, original, native_root = unit_accounting_cohort(tmp_path, rejection=rejection)
    before = {path.name: path.read_bytes() for path in native_root.iterdir()}
    manifest = accounting.correct(cohort, raw, publish_to=tmp_path / 'published')
    assert manifest['corrected_classification_count'] == 1
    corrected = json.loads((cohort / 'accounting-correction/records.json').read_text())[0]
    assert corrected['detected'] is True and corrected['caught_stage'] == 'signing'
    assert corrected['original_record'] == original['raw_record']
    assert rejection in corrected['reason_codes'] and set(original['reason_codes']) <= set(corrected['reason_codes'])
    changes = {'outcome', 'detected', 'caught_stage', 'reason_codes', 'raw_record'}
    for key, value in original.items():
        if key not in changes:assert corrected[key] == value
    assert before == {path.name: path.read_bytes() for path in native_root.iterdir()}
    assert json.loads((cohort / 'records.json').read_text()) == [original]
    assert (tmp_path / 'published/results.md').read_text().count('Derived accounting correction') == 1
    with pytest.raises(ValueError, match='already exists'):accounting.correct(cohort, raw)


@pytest.mark.parametrize('defect', ['unchanged_hash', 'unrelated_rejection', 'blocked', 'gate_allowed',
                                  'mismatched_build', 'stage_error', 'record_drift'])
def test_accounting_refuses_unproven_or_operational_artifact_rows(accounting, tmp_path, defect):
    raw, cohort, record, native_root = unit_accounting_cohort(tmp_path)
    observation_path = native_root / 'real-stage-observations.json'
    pipeline_path = native_root / 'pipeline-result.json'
    observations = json.loads(observation_path.read_text());pipeline = json.loads(pipeline_path.read_text())
    if defect == 'unchanged_hash':observations[0]['controlled_mutation']['after_sha256'] = 'a'*64
    elif defect == 'unrelated_rejection':observations[0]['result']['details']['rejection_reason'] = 'invalid_metadata'
    elif defect == 'blocked':observations[0]['result']['details']['execution_status'] = 'blocked'
    elif defect == 'gate_allowed':pipeline['policy_evaluations'][0]['decision'] = 'allow'
    elif defect == 'mismatched_build':pipeline['evidence'][0]['details']['artifacts'][0]['sha256'] = 'd'*64
    elif defect == 'stage_error':pipeline['stage_errors'] = [{'stage': 'source', 'error_type': 'ToolUnavailable'}]
    else:
        record['total_seconds'] += 10
        (native_root / 'record.json').write_text(json.dumps(record))
    observation_path.write_text(json.dumps(observations));pipeline_path.write_text(json.dumps(pipeline))
    with pytest.raises(ValueError):accounting.correct(cohort, raw)
    assert not (cohort / 'accounting-correction').exists()
